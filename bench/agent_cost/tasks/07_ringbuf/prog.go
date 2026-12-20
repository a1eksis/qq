package main

import "fmt"

const (
	capSize = 256
	mask    = 255
)

type Ring struct {
	data            [capSize]uint32
	head, tail, len uint64
}

func (r *Ring) push(v uint32) bool {
	if r.len >= capSize {
		return false
	}
	r.data[r.tail] = v
	r.tail = (r.tail + 1) & mask
	r.len++
	return true
}

func (r *Ring) pop() (uint32, bool) {
	if r.len == 0 {
		return 0, false
	}
	v := r.data[r.head]
	r.head = (r.head + 1) & mask
	r.len--
	return v, true
}

func runRing(n uint64) uint64 {
	var r Ring
	var acc uint64
	for i := uint64(0); i < n; i++ {
		v := uint32((i * 2654435761) & 0xffffffff)
		if !r.push(v) {
			if x, ok := r.pop(); ok {
				acc = (acc * 31) ^ uint64(x)
			}
			r.push(v)
		}
		if (i & 1) == 1 {
			if x, ok := r.pop(); ok {
				acc = (acc * 31) ^ uint64(x)
			}
		}
	}
	return acc ^ r.len
}

func main() {
	fmt.Println(runRing(1_000_000))
}
