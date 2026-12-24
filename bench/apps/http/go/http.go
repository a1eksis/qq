//go:build !fasthttp

package main

import (
	"io"
	"net"
	"net/http"
	"strconv"
)

func serve(ln net.Listener) error {
	return http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, 1025))
		status, body := update(err == nil && r.Method == http.MethodPost && r.RequestURI == "/usage", b)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(status)
		w.Write(body)
	}))
}
