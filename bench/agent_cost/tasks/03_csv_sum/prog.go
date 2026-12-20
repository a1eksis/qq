package main

import (
	"fmt"
	"strconv"
	"strings"
)

const data = "101,east,420,ok\n102,west,150,skip\n103,north,bad,ok\n104,south,890,ok\n105,east,305,ok\n106,west,75,err\n107,north,1250,ok\n108,south,,ok\n109,east,640,ok\n110,west,95,ok\n"

func parseCSV(src string) (uint64, uint64) {
	var sum, ok uint64
	for len(src) > 0 {
		nl := strings.IndexByte(src, '\n')
		var line string
		if nl < 0 {
			line, src = src, ""
		} else {
			line, src = src[:nl], src[nl+1:]
		}
		parts := strings.Split(line, ",")
		if len(parts) == 4 && parts[3] == "ok" {
			if v, err := strconv.ParseUint(parts[2], 10, 64); err == nil {
				sum += v
				ok++
			}
		}
	}
	return sum, ok
}

func main() {
	var total, count uint64
	for i := 0; i < 40000; i++ {
		s, ok := parseCSV(data)
		total += s
		count += ok
	}
	fmt.Println(total*1000 + count)
}
