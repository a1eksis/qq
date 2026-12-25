package main

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
	"github.com/segmentio/encoding/json"
)

const header = "service,region,status,latency_ms,bytes,note"
const maxLine = 8192
const missing = ^uint32(0)
const maxValue = 1_000_000_000

type policy struct {
	Title       string `toml:"title"`
	Region      string `toml:"region"`
	MinStatus   uint32 `toml:"min_status"`
	SlowMS      uint32 `toml:"slow_ms"`
	IncludeSlow bool   `toml:"include_slow"`
}

// Restrict spelling to literal strings and plain decimal integer fields.
func simplePolicy(text string) bool {
	count := 0
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		key, raw, ok := strings.Cut(line, "=")
		if !ok {
			return false
		}
		raw = strings.TrimSpace(raw)
		switch strings.TrimSpace(key) {
		case "title", "region":
			if !strings.HasPrefix(raw, "'") || !strings.HasSuffix(raw, "'") || strings.Count(raw, "'") != 2 {
				return false
			}
		case "min_status", "slow_ms":
			if _, err := strconv.ParseUint(raw, 10, 32); err != nil {
				return false
			}
		case "include_slow":
			if raw != "true" && raw != "false" {
				return false
			}
		default:
			return false
		}
		count++
	}
	return count == 5
}

func readPolicy(path string) (policy, error) {
	var p policy
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return p, err
	}
	if len(b) > 4096 || !utf8.Valid(b) || !simplePolicy(string(b)) {
		return p, errors.New("invalid policy")
	}
	if err := toml.NewDecoder(bytes.NewReader(b)).DisallowUnknownFields().Decode(&p); err != nil {
		return p, err
	}
	printable := func(s string) bool {
		return len(s) > 0 && len(s) <= 128 && textOK(s) && !strings.ContainsRune(s, 127)
	}
	if !printable(p.Title) || !printable(p.Region) || p.MinStatus < 100 || p.MinStatus > 599 || p.SlowMS > 86_400_000 {
		return p, errors.New("invalid policy values")
	}
	return p, nil
}

type row struct {
	Service   uint32 `json:"service"`
	Region    string `json:"region"`
	Status    uint32 `json:"status"`
	LatencyMS uint32 `json:"latency_ms"`
	Bytes     uint32 `json:"bytes"`
	Note      string `json:"note"`
}

func textOK(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 32 {
			return false
		}
	}
	return true
}

func (r *row) valid() bool {
	return r.Service >= 1 && r.Service <= maxValue &&
		len(r.Region) >= 1 && len(r.Region) <= 32 &&
		r.Status >= 100 && r.Status <= 599 && r.LatencyMS <= 86_400_000 && r.Bytes <= maxValue &&
		len(r.Note) <= 256 && textOK(r.Region) && textOK(r.Note)
}

func (r *row) json(line []byte) bool {
	// A missing or null member leaves its destination untouched.
	*r = row{LatencyMS: missing, Bytes: missing, Note: "\x00"}
	const flags = json.ZeroCopy | json.DisallowUnknownFields | json.DontMatchCaseInsensitiveStructFields
	rest, err := json.Parse(line, r, flags)
	if err != nil || len(rest) != 0 {
		return false
	}
	// Six required fields leave no room for a duplicate unless there are
	// extra colons. Check those and Unicode escapes with a strict decoder.
	if bytes.Count(line, []byte(":")) > 6 || bytes.Contains(line, []byte("\\u")) {
		return jsontext.Value(line).IsValid()
	}
	return true
}

// Bound the prefix before multiplying. CSV permits any number of leading zeroes.
func number(s string) uint32 {
	if len(s) == 0 {
		return missing
	}
	var n uint32
	for i := 0; i < len(s); i++ {
		digit := uint32(s[i] - '0')
		if digit > 9 || n > maxValue/10 {
			return missing
		}
		n = n*10 + digit
	}
	return n
}

// A quote cannot span lines. Keep the next record intact after bad input.
func (r *row) csv(line string) bool {
	var fields [6]string
	quoted := strings.IndexByte(line, '"') >= 0
	for i := range fields {
		if quoted && strings.HasPrefix(line, "\"") {
			pos := 1
			for {
				end := strings.IndexByte(line[pos:], '"')
				if end < 0 {
					return false
				}
				end += pos
				if end+1 < len(line) && line[end+1] == '"' {
					pos = end + 2
					continue
				}
				fields[i] = strings.ReplaceAll(line[1:end], "\"\"", "\"")
				line = line[end+1:]
				break
			}
		} else {
			end := strings.IndexByte(line, ',')
			if end < 0 {
				end = len(line)
			}
			if quoted && strings.IndexByte(line[:end], '"') >= 0 {
				return false
			}
			fields[i], line = line[:end], line[end:]
		}
		if i < len(fields)-1 {
			if len(line) == 0 || line[0] != ',' {
				return false
			}
			line = line[1:]
		}
	}
	if line != "" {
		return false
	}
	*r = row{number(fields[0]), fields[1], number(fields[2]), number(fields[3]), number(fields[4]), fields[5]}
	return true
}

// One SipHash round following the reference algorithm by Aumasson and Bernstein.
func sipRound(a, b, c, d uint64) (uint64, uint64, uint64, uint64) {
	a += b
	b = bits.RotateLeft64(b, 13) ^ a
	a = bits.RotateLeft64(a, 32)
	c += d
	d = bits.RotateLeft64(d, 16) ^ c
	a += d
	d = bits.RotateLeft64(d, 21) ^ a
	c += b
	b = bits.RotateLeft64(b, 17) ^ c
	c = bits.RotateLeft64(c, 32)
	return a, b, c, d
}

type sipKey struct{ k0, k1 uint64 }

// SipHash-1-3 over one little-endian uint64 and the final length block.
func (k sipKey) hash(id uint64) uint64 {
	a, b := k.k0^0x736f6d6570736575, k.k1^0x646f72616e646f6d
	c, d := k.k0^0x6c7967656e657261, k.k1^0x7465646279746573
	for _, m := range [...]uint64{id, 8 << 56} {
		d ^= m
		a, b, c, d = sipRound(a, b, c, d)
		a ^= m
	}
	c ^= 0xff
	for range 3 {
		a, b, c, d = sipRound(a, b, c, d)
	}
	return a ^ b ^ c ^ d
}

type service struct {
	id          uint64
	worst       uint32
	hits, bytes uint64
	note        string
}

type report struct {
	policy
	rows, invalid, selected uint64
	key                     sipKey
	slots                   []int
	services                []service
}

// Open addressing with linear probing. Slot zero means empty.
func (p *report) lookup(id uint64) int {
	mask := len(p.slots) - 1
	i := int(p.key.hash(id) & uint64(mask))
	for p.slots[i] != 0 && p.services[p.slots[i]-1].id != id {
		i = (i + 1) & mask
	}
	return i
}

func (p *report) grow() {
	p.slots = make([]int, max(16, 2*len(p.slots)))
	for i := range p.services {
		p.slots[p.lookup(p.services[i].id)] = i + 1
	}
}

func (p *report) add(r *row) {
	if r.Region != p.Region || (r.Status < p.MinStatus && (!p.IncludeSlow || r.LatencyMS < p.SlowMS)) {
		return
	}
	p.selected++
	if len(p.services) >= len(p.slots)-len(p.slots)/4 {
		p.grow()
	}
	id := uint64(r.Service)
	i := p.lookup(id)
	if p.slots[i] == 0 {
		// Zero-copy strings expire at the next read.
		p.services = append(p.services, service{id: id, note: strings.Clone(r.Note)})
		p.slots[i] = len(p.services)
	}
	s := &p.services[p.slots[i]-1]
	s.hits++
	s.bytes += uint64(r.Bytes)
	s.worst = max(s.worst, r.LatencyMS)
}

// An oversized line consumes exactly one row even when it spans many buffers.
func nextLine(in *bufio.Reader) ([]byte, error) {
	line, err := in.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		for err == bufio.ErrBufferFull {
			_, err = in.ReadSlice('\n')
		}
		if err == io.EOF {
			err = nil
		}
		return nil, err
	}
	if err == io.EOF && len(line) > 0 {
		return line, nil
	}
	if err != nil {
		return nil, err
	}
	line = line[:len(line)-1]
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return line, nil
}

func (p *report) read(path string, csv bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	in := bufio.NewReaderSize(f, 64*1024)
	if csv {
		if line, err := nextLine(in); err != nil || string(line) != header {
			return errors.New("bad CSV header")
		}
	}
	var r row
	for {
		line, err := nextLine(in)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		p.rows++
		ok := len(line) > 0 && len(line) <= maxLine && utf8.Valid(line)
		if ok {
			if csv {
				ok = r.csv(string(line))
			} else {
				ok = r.json(line)
			}
		}
		if !ok || !r.valid() {
			p.invalid++
			continue
		}
		p.add(&r)
	}
}

func (p *report) write() error {
	out := bufio.NewWriterSize(os.Stdout, 64*1024)
	escape := strings.NewReplacer("\\", "\\\\", "\"", "\\\"")
	html := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&#39;")
	fmt.Fprintf(out, `{"title":"%s","rows":%d,"invalid":%d,"selected":%d,"services":[`, escape.Replace(p.Title), p.rows, p.invalid, p.selected)
	for i, s := range p.services {
		if i != 0 {
			out.WriteByte(',')
		}
		fmt.Fprintf(out, `{"service":%d,"hits":%d,"bytes":%d,"worst_ms":%d,"note":"%s"}`, s.id, s.hits, s.bytes, s.worst, escape.Replace(s.note))
	}
	fmt.Fprintf(out, "]}\n<table><caption>%s</caption>", html.Replace(p.Title))
	for _, s := range p.services {
		fmt.Fprintf(out, "<tr><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%s</td></tr>", s.id, s.hits, s.bytes, s.worst, html.Replace(s.note))
	}
	out.WriteString("</table>\n")
	return out.Flush()
}

func run(args []string) error {
	if len(args) != 4 || args[0] != "keyed" {
		return errors.New("expected keyed, policy, CSV and NDJSON files")
	}
	config, err := readPolicy(args[1])
	if err != nil {
		return err
	}
	var seed [16]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return err
	}
	key := sipKey{binary.LittleEndian.Uint64(seed[:8]), binary.LittleEndian.Uint64(seed[8:])}
	p := report{policy: config, key: key}
	if err := p.read(args[2], true); err != nil {
		return err
	}
	if err := p.read(args[3], false); err != nil {
		return err
	}
	slices.SortFunc(p.services, func(a, b service) int { return cmp.Compare(a.id, b.id) })
	return p.write()
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
