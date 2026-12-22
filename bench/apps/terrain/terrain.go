package main

import (
	"bytes"
	"encoding/binary"
	"os"
)

// The pending costs lie between the current cost and current + 9.
func distances(grid []byte, stride int) []byte {
	cost := bytes.Repeat([]byte{0xff}, 4*len(grid))
	var buckets [10][]int
	start := stride + 1
	binary.LittleEndian.PutUint32(cost[4*start:], 0)
	grid[start] = 0
	buckets[0] = append(buckets[0], start)
	pending := 1
	for distance := 0; pending > 0; distance++ {
		slot := distance % 10
		for len(buckets[slot]) > 0 {
			last := len(buckets[slot]) - 1
			cell := buckets[slot][last]
			buckets[slot] = buckets[slot][:last]
			pending--
			for _, next := range [...]int{cell - 1, cell + 1, cell - stride, cell + stride} {
				weight := grid[next]
				if weight == 0 {
					continue
				}
				// Every way into this cell costs the same, so first discovery is final.
				grid[next] = 0
				candidate := distance + int(weight)
				binary.LittleEndian.PutUint32(cost[4*next:], uint32(candidate))
				dst := candidate % 10
				buckets[dst] = append(buckets[dst], next)
				pending++
			}
		}
	}
	return cost
}

func main() {
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	width := int(binary.LittleEndian.Uint32(data))
	height := int(binary.LittleEndian.Uint32(data[4:]))
	if width < 1 || width > 2048 || height < 1 || height > 2048 || len(data) != 8+width*height {
		panic("invalid terrain size")
	}

	// A blocked border keeps row ends from connecting.
	stride := width + 2
	grid := make([]byte, stride*(height+2))
	for y := range height {
		src := 8 + y*width
		dst := (y+1)*stride + 1
		copy(grid[dst:dst+width], data[src:src+width])
	}
	cost := distances(grid, stride)
	// Pack rows in place. Every destination starts before its source.
	output := cost[:0]
	for y := range height {
		row := (y+1)*stride + 1
		output = append(output, cost[4*row:4*(row+width)]...)
	}
	if _, err := os.Stdout.Write(output); err != nil {
		panic(err)
	}
}
