package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const logs = "2026-12-20 INFO boot ok\n2026-12-20 WARN cache miss key=42\n2026-12-20 ERROR disk full dev=0\n2026-12-20 INFO req path=/v1 ms=3\n2026-12-20 WARN slow query ms=410\n2026-12-20 ERROR timeout peer=10\n2026-12-20 INFO gc skipped\n2026-12-20 WARN retry count=2\n2026-12-20 INFO shutdown clean\n2026-12-20 ERROR auth denied user=7\n"

func filterLogs(src, needle string) (uint64, uint64) {
	var lines, chars uint64
	for len(src) > 0 {
		nl := strings.IndexByte(src, '\n')
		var line string
		if nl < 0 {
			line, src = src, ""
		} else {
			line, src = src[:nl], src[nl+1:]
		}
		if strings.Contains(line, needle) {
			lines++
			chars += uint64(len(line))
		}
	}
	return lines, chars
}

func main() {
	needle := "WARN"
	reps := uint64(25000)
	if len(os.Args) > 1 {
		needle = os.Args[1]
	}
	if len(os.Args) > 2 {
		if v, err := strconv.ParseUint(os.Args[2], 10, 64); err == nil {
			reps = v
		}
	}
	var tl, tc uint64
	for r := uint64(0); r < reps; r++ {
		l, c := filterLogs(logs, needle)
		tl += l
		tc += c
	}
	fmt.Println(tl*100000 + tc)
}
