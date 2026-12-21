package main

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
)

type report struct {
	errors, total uint64
	times         []uint64
}

func number(field []byte) uint64 {
	n, err := strconv.ParseUint(string(field), 10, 64)
	if err != nil {
		panic(err)
	}
	return n
}

func main() {
	input, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	reports := make(map[string]*report)
	tab := []byte{'\t'}
	for len(input) > 0 {
		route, rest, _ := bytes.Cut(input, tab)
		status, rest, _ := bytes.Cut(rest, tab)
		size, rest, _ := bytes.Cut(rest, tab)
		latency, rest, _ := bytes.Cut(rest, []byte{'\n'})
		input = rest
		r := reports[string(route)]
		if r == nil {
			r = &report{}
			reports[string(route)] = r
		}
		if number(status) >= 500 {
			r.errors++
		}
		r.total += number(size)
		r.times = append(r.times, number(latency))
	}

	for _, route := range slices.Sorted(maps.Keys(reports)) {
		r := reports[route]
		slices.Sort(r.times)
		n := len(r.times)
		percentile := func(p int) uint64 { return r.times[(n*p-1)/100] }
		fmt.Printf("%s\t%d\t%d\t%d\t%d\t%d\t%d\n", route, n, r.errors, r.total, percentile(50), percentile(95), percentile(99))
	}
}
