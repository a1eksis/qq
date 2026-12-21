package main

import (
	"bufio"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
)

func main() {
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	own := make(map[string]uint64)
	for line := range strings.Lines(string(data)) {
		path, raw, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			panic(err)
		}
		own[path] += n
	}

	// Expand each distinct stack once, regardless of how often it was sampled.
	total := maps.Clone(own)
	for path, n := range own {
		for {
			i := strings.LastIndexByte(path, ';')
			if i < 0 {
				break
			}
			path = path[:i]
			total[path] += n
		}
	}

	out := bufio.NewWriter(os.Stdout)
	for _, path := range slices.Sorted(maps.Keys(total)) {
		row := append(out.AvailableBuffer(), path...)
		row = strconv.AppendUint(append(row, '\t'), total[path], 10)
		row = strconv.AppendUint(append(row, '\t'), own[path], 10)
		out.Write(append(row, '\n'))
	}
	if err := out.Flush(); err != nil {
		panic(err)
	}
}
