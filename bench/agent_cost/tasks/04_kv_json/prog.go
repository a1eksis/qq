package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

const data = "{\"id\":1,\"kind\":\"job\",\"cost\":175,\"ok\":true}\n{\"id\":2,\"kind\":\"job\",\"cost\":400,\"ok\":false}\n{\"ok\":true,\"id\":3,\"cost\":250,\"kind\":\"io\"}\n{\"id\":4,\"cost\":90,\"kind\":\"net\",\"ok\":true}\n{\"id\":5,\"kind\":\"job\",\"ok\":false,\"cost\":999}\n{\"kind\":\"cpu\",\"cost\":610,\"ok\":true,\"id\":6}\n{\"id\":7,\"kind\":\"job\",\"cost\":0,\"ok\":true}\n{\"ok\":true,\"cost\":315,\"id\":8,\"kind\":\"db\"}\n"

type rec struct {
	Cost uint64 `json:"cost"`
	Ok   bool   `json:"ok"`
}

func extract(src string) (uint64, uint64) {
	var sum, hits uint64
	for _, line := range strings.Split(strings.TrimSuffix(src, "\n"), "\n") {
		var r rec
		if json.Unmarshal([]byte(line), &r) == nil && r.Ok {
			sum += r.Cost
			hits++
		}
	}
	return sum, hits
}

func main() {
	var total, hits uint64
	for i := 0; i < 40000; i++ {
		s, h := extract(data)
		total += s
		hits += h
	}
	fmt.Println(total*1000 + hits)
}
