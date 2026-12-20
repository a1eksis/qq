package main

import "fmt"

func tot(p, q, r float64) float64 {
	s := p * q
	t := s * r
	return s + t
}

func run(n uint64) uint64 {
	acc := 0.0
	for i := uint64(0); i < n; i++ {
		p := 1.0 + float64(i%100)*0.25
		q := 1.0 + float64(i%7)
		acc += tot(p, q, 0.0625)
	}
	return uint64(acc * 64.0)
}

func main() {
	fmt.Println(run(2_000_000))
}
