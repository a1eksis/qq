package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const space = " \t\r\n\f"

// shortcut: scan static HTML, use an HTML5 parser for malformed markup.
type scanner struct{ rest string }

func (s *scanner) raw(name string) string {
	raw := s.rest
	for {
		i := strings.Index(s.rest, "</")
		if i < 0 {
			break
		}
		s.rest = s.rest[i+2:]
		if len(s.rest) > len(name) && strings.EqualFold(s.rest[:len(name)], name) &&
			strings.IndexByte(space+">", s.rest[len(name)]) >= 0 {
			body := raw[:len(raw)-len(s.rest)-2]
			_, s.rest, _ = strings.Cut(s.rest, ">")
			return body
		}
	}
	s.rest = ""
	return raw
}

func (s *scanner) next(text *strings.Builder) (string, string) {
	for s.rest != "" {
		before, tag, found := strings.Cut(s.rest, "<")
		if text != nil {
			text.WriteString(before)
		}
		s.rest = tag
		if !found {
			break
		}
		if strings.HasPrefix(tag, "!--") {
			_, s.rest, _ = strings.Cut(tag[3:], "-->")
			continue
		}
		if tag == "" || !(tag[0] >= 'A' && tag[0] <= 'Z' || tag[0] >= 'a' && tag[0] <= 'z' || strings.IndexByte("/!?", tag[0]) >= 0) {
			if text != nil {
				text.WriteByte('<')
			}
			continue
		}
		i := 0
		for i < len(tag) && tag[i] != '>' {
			if tag[i] == '"' || tag[i] == '\'' {
				n := strings.IndexByte(tag[i+1:], tag[i])
				if n < 0 {
					return "", ""
				}
				i += n + 1
			}
			i++
		}
		if i == len(tag) {
			return "", ""
		}
		s.rest = tag[i+1:]
		tag = tag[:i]
		end := strings.IndexAny(tag[1:], space+"/") + 1
		if end == 0 {
			end = len(tag)
		}
		name := strings.ToLower(tag[:end])
		switch name {
		case "script", "style", "title":
			s.raw(name)
		default:
			return name, tag[end:]
		}
	}
	return "", ""
}

func attributes(s string) map[string]string {
	attrs := make(map[string]string)
	for {
		s = strings.TrimLeft(s, space+"/=")
		if s == "" {
			return attrs
		}
		i := strings.IndexAny(s, space+"/=")
		if i < 0 {
			i = len(s)
		}
		key := strings.ToLower(s[:i])
		s = strings.TrimLeft(s[i:], space)
		value := ""
		if strings.HasPrefix(s, "=") {
			s = strings.TrimLeft(s[1:], space)
			if len(s) > 0 && (s[0] == '"' || s[0] == '\'') {
				value, s, _ = strings.Cut(s[1:], s[:1])
			} else if end := strings.IndexAny(s, space); end >= 0 {
				value, s = s[:end], s[end:]
			} else {
				value, s = s, ""
			}
		}
		if _, found := attrs[key]; !found {
			attrs[key] = html.UnescapeString(value)
		}
	}
}

type element struct {
	Href  *string           `json:"href,omitempty"`
	Tag   string            `json:"tag,omitempty"`
	Attrs map[string]string `json:"attrs"`
	Text  string            `json:"text"`
}

func extract(page string) []byte {
	s := scanner{page}
	result := map[string][]element{"links": {}, "fields": {}}
	for {
		name, raw := s.next(nil)
		if name == "" {
			break
		}
		link := name == "a" || name == "area"
		if !link && name != "input" && name != "select" && name != "textarea" && name != "button" {
			continue
		}
		item := element{Attrs: attributes(raw)}
		group := "fields"
		if link {
			href, found := item.Attrs["href"]
			if !found {
				continue
			}
			delete(item.Attrs, "href")
			item.Href = &href
			group = "links"
		} else {
			item.Tag = name
		}
		var text strings.Builder
		switch name {
		case "textarea":
			text.WriteString(s.raw(name))
		case "a", "select", "button":
			for {
				child, _ := s.next(&text)
				if child == "" || child == "/"+name {
					break
				}
			}
		}
		item.Text = html.UnescapeString(strings.Trim(text.String(), space))
		result[group] = append(result[group], item)
	}
	out, err := json.Marshal(result)
	if err != nil {
		panic(err)
	}
	return out
}

func read(source string) ([]byte, error) {
	if strings.HasPrefix(source, "https://") {
		cmd := exec.Command("curl", "-q", "-fsSLg", "--proto", "=https", "--max-time", "15", "--max-filesize", "4194304", "--", source)
		cmd.Stderr = os.Stderr
		return cmd.Output()
	}
	return os.ReadFile(source)
}

func loopback(page []byte, count int) ([]byte, time.Duration, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, 0, err
	}
	server := &http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Connection", "close")
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		w.Write(page)
	})}
	go server.Serve(listener)
	defer server.Close()
	url := "http://" + listener.Addr().String() + "/"
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true}, Timeout: 5 * time.Second}
	var output []byte
	start := time.Now()
	for i := 0; i < count; i++ {
		response, err := client.Get(url)
		if err != nil {
			return nil, 0, fmt.Errorf("request %d/%d: %w", i+1, count, err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			return nil, 0, err
		}
		if response.StatusCode != 200 || len(body) != len(page) {
			return nil, 0, errors.New("unexpected HTTP response")
		}
		output = extract(string(body))
	}
	return output, time.Since(start), nil
}

func run(args []string) error {
	local := len(args) > 0 && args[0] == "--loopback"
	if local {
		args = args[1:]
	}
	source, count := "https://example.com/", 1
	if len(args) > 0 {
		source = args[0]
	}
	if len(args) == 2 {
		n, err := strconv.Atoi(args[1])
		if err != nil {
			return err
		}
		count = n
	}
	if count < 1 || len(args) > 2 {
		return errors.New("usage: links [--loopback] [URL|FILE [positive repeat count]]")
	}
	page, err := read(source)
	if err != nil {
		return err
	}
	if !utf8.Valid(page) {
		return errors.New("expected UTF-8 HTML")
	}
	var output []byte
	var elapsed time.Duration
	if local {
		output, elapsed, err = loopback(page, count)
		if err != nil {
			return err
		}
	} else {
		src := string(page)
		start := time.Now()
		for i := 0; i < count; i++ {
			output = extract(src)
		}
		elapsed = time.Since(start)
	}
	if len(args) == 2 {
		fmt.Fprintln(os.Stderr, elapsed.Nanoseconds())
	}
	_, err = fmt.Println(string(output))
	return err
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
