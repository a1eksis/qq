//go:build fasthttp

package main

import (
	"net"

	"github.com/valyala/fasthttp"
)

func serve(ln net.Listener) error {
	return fasthttp.Serve(ln, func(ctx *fasthttp.RequestCtx) {
		status, body := update(ctx.IsPost() && string(ctx.RequestURI()) == "/usage", ctx.PostBody())
		ctx.SetStatusCode(status)
		ctx.SetContentType("application/json")
		ctx.Response.SetBodyRaw(body)
	})
}
