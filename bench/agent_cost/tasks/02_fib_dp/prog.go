package main

import "fmt"

const mod uint64 = 1_000_000_007

func fibSum(n uint64) uint64 {
	var a, b, total uint64 = 0, 1, 0
	for i := uint64(0); i < n; i++ {
		total += a
		if total >= mod {
			total -= mod
		}
		c := a + b
		if c >= mod {
			c -= mod
		}
		a = b
		b = c
	}
	return total
}

func main() {
	var ans uint64
	for k := uint64(0); k < 10; k++ {
		ans = (ans + fibSum(1_000_000+k)) % mod
	}
	fmt.Println(ans)
}
