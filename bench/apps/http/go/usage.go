package main

import (
	"encoding/json/v2"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
)

type usage struct {
	Account uint64 `json:"account"`
	Region  uint64 `json:"region"`
	Units   uint64 `json:"units"`
}

type totals struct {
	Account      uint64 `json:"account"`
	Region       uint64 `json:"region"`
	AccountUnits uint64 `json:"account_units"`
	RegionUnits  uint64 `json:"region_units"`
}

var accounts, regions [64]atomic.Uint64

func update(valid bool, body []byte) (int, []byte) {
	var m usage
	if !valid || len(body) > 1024 || json.Unmarshal(body, &m) != nil ||
		m.Account < 1 || m.Account > 64 || m.Region < 1 || m.Region > 64 ||
		m.Units < 1 || m.Units > 1_000_000 {
		return 400, []byte("{}")
	}
	b, err := json.Marshal(totals{
		Account:      m.Account,
		Region:       m.Region,
		AccountUnits: accounts[m.Account-1].Add(m.Units),
		RegionUnits:  regions[m.Region-1].Add(m.Units),
	})
	if err != nil {
		panic(err)
	}
	return 200, b
}

func main() {
	if len(os.Args) != 2 {
		panic("expected worker count")
	}
	n, err := strconv.ParseUint(os.Args[1], 10, 16)
	if err != nil || n < 1 || n > 256 {
		panic("expected 1 to 256 workers")
	}
	runtime.GOMAXPROCS(int(n))
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	fmt.Println("PORT", ln.Addr().(*net.TCPAddr).Port)
	if err := serve(ln); err != nil {
		panic(err)
	}
}
