"""Extract links and form fields from a UTF-8 HTML file or HTTPS URL."""
import json
import subprocess
import sys
import threading
import time
from html import unescape
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class Links(HTMLParser):
    CDATA_CONTENT_ELEMENTS = ("script", "style", "title", "textarea")

    def __init__(self):
        super().__init__()
        self.result = {"links": [], "fields": []}
        self.active = None
        self.text = []

    def handle_starttag(self, tag, attrs):
        if tag not in ("a", "area", "input", "button", "select", "textarea"):
            return
        attrs = {k: v or "" for k, v in reversed(attrs)}
        if tag in ("a", "area"):
            if "href" not in attrs:
                return
            item = {"href": attrs.pop("href"), "attrs": attrs, "text": ""}
            self.result["links"].append(item)
        else:
            item = {"tag": tag, "attrs": attrs, "text": ""}
            self.result["fields"].append(item)
        if tag not in ("area", "input"):
            self.finish()
            self.active = tag, item

    def handle_data(self, data):
        if self.active and self.cdata_elem not in ("script", "style", "title"):
            self.text.append(unescape(data) if self.cdata_elem == "textarea" else data)

    def handle_endtag(self, tag):
        if self.active and tag == self.active[0]:
            self.finish()

    def finish(self):
        if self.active:
            self.active[1]["text"] = "".join(self.text).strip(" \t\r\n\f")
            self.text.clear()
            self.active = None


def extract(page):
    parser = Links()
    parser.feed(page)
    parser.close()
    parser.finish()
    return json.dumps(parser.result, ensure_ascii=False, separators=(",", ":"))


def read(source):
    if source.startswith("https://"):
        return subprocess.check_output([
            "curl", "-q", "-fsSLg", "--proto", "=https", "--max-time", "15",
            "--max-filesize", "4194304", "--", source,
        ]).decode("utf-8")
    return Path(source).read_bytes().decode("utf-8")


def loopback(page, count):
    body = page.encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 5

        def do_GET(self):
            if self.path != "/":
                self.send_error(404)
                return
            self.send_response_only(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            start = time.perf_counter_ns()
            for _ in range(count):
                conn = HTTPConnection(*server.server_address, timeout=5)
                try:
                    conn.request("GET", "/", headers={"Connection": "close"})
                    response = conn.getresponse()
                    data = response.read()
                    if response.status != 200 or len(data) != len(body):
                        raise ValueError("Unexpected HTTP response")
                    output = extract(data.decode("utf-8"))
                finally:
                    conn.close()
            return output, time.perf_counter_ns() - start
        finally:
            server.shutdown()
            thread.join()


def main(args):
    local = args[:1] == ["--loopback"]
    if local:
        args = args[1:]
    count = int(args[1]) if len(args) == 2 else 1
    if len(args) > 2 or count < 1:
        raise ValueError("usage: links.py [--loopback] [URL|FILE [positive repeat count]]")
    page = read(args[0] if args else "https://example.com/")
    if local:
        output, elapsed = loopback(page, count)
    else:
        start = time.perf_counter_ns()
        for _ in range(count):
            output = extract(page)
        elapsed = time.perf_counter_ns() - start
    if len(args) == 2:
        print(elapsed, file=sys.stderr)
    print(output)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, subprocess.CalledProcessError, HTTPException) as error:
        sys.exit(str(error))
