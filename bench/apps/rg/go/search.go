package main

import (
	"bytes"
	"io"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

type query struct {
	needle []byte
	re     *regexp.Regexp
}

func newQuery(mode, pattern string) *query {
	if pattern == "" || strings.Contains(pattern, "\n") {
		return nil
	}
	switch mode {
	case "fixed":
		return &query{needle: []byte(pattern)}
	case "regex":
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil
		}
		prefix, _ := re.LiteralPrefix()
		if strings.Contains(prefix, "\n") {
			prefix = ""
		}
		return &query{[]byte(prefix), re}
	}
	return nil
}

func (q *query) count(data []byte) int {
	hits := 0
	for len(data) > 0 {
		pos := bytes.Index(data, q.needle)
		if pos < 0 {
			break
		}
		end := bytes.IndexByte(data[pos:], '\n')
		if end < 0 {
			end = len(data)
		} else {
			end += pos
		}
		if q.re == nil || q.re.Match(data[bytes.LastIndexByte(data[:pos], '\n')+1:end]) {
			hits++
		}
		if end == len(data) {
			break
		}
		data = data[end+1:]
	}
	return hits
}

type worker struct {
	*query
	block, output []byte
}

func (w *worker) scan(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hits, start := 0, 0
	for {
		if start == len(w.block) {
			w.block = append(w.block, make([]byte, len(w.block))...)
		}
		n, err := f.Read(w.block[start:])
		chunk := w.block[start : start+n]
		if bytes.IndexByte(chunk, 0) >= 0 {
			return nil
		}
		if last := bytes.LastIndexByte(chunk, '\n'); last >= 0 {
			end := start + last + 1
			hits += w.count(w.block[:end])
			start = copy(w.block, w.block[end:start+n])
		} else {
			start += n
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	hits += w.count(w.block[:start])
	if hits > 0 {
		w.output = append(w.output, path...)
		w.output = append(w.output, 0)
		w.output = strconv.AppendInt(w.output, int64(hits), 10)
		w.output = append(w.output, '\n')
	}
	return nil
}

type pool struct {
	ready  *sync.Cond
	dirs   []string
	active int
	failed bool
}

func (p *pool) next() string {
	p.ready.L.Lock()
	defer p.ready.L.Unlock()
	for len(p.dirs) == 0 && p.active != 0 && !p.failed {
		p.ready.Wait()
	}
	if len(p.dirs) == 0 || p.failed {
		return ""
	}
	last := len(p.dirs) - 1
	dir := p.dirs[last]
	p.dirs = p.dirs[:last]
	p.active++
	return dir
}

func (w *worker) visit(p *pool, dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	entries, err := f.ReadDir(-1)
	f.Close()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		path := dir + "/" + name
		if entry.IsDir() {
			p.ready.L.Lock()
			p.dirs = append(p.dirs, path)
			p.ready.Signal()
			p.ready.L.Unlock()
		} else if entry.Type().IsRegular() {
			if err := w.scan(path); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *pool) run(q *query, done *sync.WaitGroup) {
	defer done.Done()
	w := worker{query: q, block: make([]byte, 65536)}
	for dir := p.next(); dir != ""; dir = p.next() {
		err := w.visit(p, dir)
		p.ready.L.Lock()
		p.active--
		p.failed = p.failed || err != nil
		if p.active == 0 || p.failed {
			p.ready.Broadcast()
		}
		p.ready.L.Unlock()
	}
	if _, err := os.Stdout.Write(w.output); err != nil {
		p.ready.L.Lock()
		p.failed = true
		p.ready.Broadcast()
		p.ready.L.Unlock()
	}
}

func main() {
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	n, err := strconv.ParseUint(os.Args[1], 10, 8)
	if err != nil || n < 1 || n > 64 {
		os.Exit(2)
	}
	q := newQuery(os.Args[2], os.Args[3])
	if q == nil {
		os.Exit(2)
	}
	runtime.GOMAXPROCS(int(n))
	p := pool{ready: sync.NewCond(&sync.Mutex{}), dirs: []string{"."}}
	var done sync.WaitGroup
	done.Add(int(n))
	for i := 0; i < int(n); i++ {
		go p.run(q, &done)
	}
	done.Wait()
	if p.failed {
		os.Exit(1)
	}
}
