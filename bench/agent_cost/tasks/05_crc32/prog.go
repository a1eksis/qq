package main

import (
	"fmt"
	"hash/crc32"
)

func main() {
	var buf [4096]byte
	for i := range buf {
		buf[i] = byte((i*37 + 17) & 255)
	}
	var c uint32
	for r := 0; r < 1024; r++ {
		c = crc32.Update(c, crc32.IEEETable, buf[:])
	}
	fmt.Println(c)
}
