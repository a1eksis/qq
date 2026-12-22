package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
)

func main() {
	file, err := os.Open(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	decoder.UseNumber()
	var sum, count uint64
	for {
		var record map[string]any
		if err := decoder.Decode(&record); err == io.EOF {
			break
		} else if err != nil {
			log.Fatal(err)
		}
		if record["ok"] == true {
			cost, err := record["cost"].(json.Number).Int64()
			if err != nil {
				log.Fatal(err)
			}
			sum += uint64(cost)
			count++
		}
	}
	fmt.Println(sum, count)
}
