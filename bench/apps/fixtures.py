"""Generate valid input files and independent reference answers, outside the timer."""
import heapq
import itertools
import json
import math
import random
import struct
from collections import Counter, defaultdict


def reports(path):
    rng = random.Random(631)
    routes = [f"/api/v{v}/{op}/{zone}" for v in (1, 2)
              for op in ("list", "prices", "stock", "search", "cart", "order", "ship", "track")
              for zone in range(8)]
    statuses = (201, 304, 400, 404, 429, 500, 503) + (200,) * 25
    times = defaultdict(list)
    errors, sizes = Counter(), Counter()
    with path.open("wb") as out:
        for _ in range(1_000_000):
            k = rng.getrandbits(7)
            route = routes[k]
            status = statuses[rng.getrandbits(5)]
            size = rng.getrandbits(21)
            latency = 10 + rng.getrandbits(12 + k % 5)
            if rng.getrandbits(6) == 0:
                latency *= 30
            out.write(f"{route}\t{status}\t{size}\t{latency}\n".encode())
            times[route].append(latency)
            errors[route] += status >= 500
            sizes[route] += size
    answer = []
    for route, samples in sorted(times.items()):
        samples.sort()
        n = len(samples)
        quantiles = [samples[math.ceil(n * p / 100) - 1] for p in (50, 95, 99)]
        row = [route, n, errors[route], sizes[route], *quantiles]
        answer.append("\t".join(map(str, row)) + "\n")
    return "".join(answer).encode()


def stacks(path):
    rng = random.Random(817)
    paths = list(itertools.product(
        ("server", "worker"), ("handle", "handle_async", "retry"),
        ("search", "index", "checkout", "report", "login", "submit", "store", "load"),
        ("record", "query", "prepare", "reply"), ("fetch", "decode", "encode", "merge"),
        ("column", "header", "body", "key", "value"), ("compare", "copy", "format", "reserve")))
    own, total = Counter(), Counter()
    with path.open("wb") as out:
        for _ in range(200_000):
            frames = rng.choice(paths)
            prefix = frames[:rng.randrange(1, 7)] if rng.getrandbits(3) == 0 else frames
            stack = ";".join(("run", *prefix))
            count = 1 + rng.getrandbits(7)
            out.write(f"{stack} {count}\n".encode())
            own[stack] += count
            total["run"] += count
            node = "run"
            for frame in prefix:
                node += ";" + frame
                total[node] += count
    return "".join(f"{s}\t{total[s]}\t{own[s]}\n" for s in sorted(total)).encode()


def landscape(width, height):
    rng = random.Random(4)
    levels = [0] * (width * height)
    # Add five scales of bilinearly interpolated height, entirely in integers.
    for step in (128, 64, 32, 16, 8):
        cols = width // step + 2
        noise = [[rng.getrandbits(8) for _ in range(cols)] for _ in range(height // step + 2)]
        for y in range(height):
            j, dy = divmod(y, step)
            row = [(step - dy) * a + dy * b for a, b in zip(noise[j], noise[j + 1])]
            for x in range(width):
                i, dx = divmod(x, step)
                levels[y * width + x] += ((step - dx) * row[i] + dx * row[i + 1]) // step
    return bytes(max(0, min(9, (n - 21000) // 2300)) for n in levels)


def terrain(path):
    width, height = 768, 512
    grid = landscape(width, height)
    path.write_bytes(struct.pack("<II", width, height) + grid)
    # Independent of the circular queues used by the four implementations.
    assert grid[0]
    costs = [0xffffffff] * len(grid)
    costs[0] = 0
    heap = [(0, 0)]
    while heap:
        d, i = heapq.heappop(heap)
        if d != costs[i]:
            continue
        y, x = divmod(i, width)
        for a, b in ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)):
            if 0 <= a < width and 0 <= b < height:
                j = b * width + a
                if grid[j] and d + grid[j] < costs[j]:
                    costs[j] = d + grid[j]
                    heapq.heappush(heap, (costs[j], j))
    return struct.pack(f"<{len(costs)}I", *costs)



def links(path):
    links, fields = [], []
    with path.open("w", encoding="utf-8", newline="\n") as out:
        out.write('<!doctype html><html lang="en"><title>Package index</title><body><form>\n')
        for i in range(8192):
            name, version = f"pkg-{i:04}", f"{i % 12}.{i % 19}.{i % 5}"
            out.write(f'<article data-id="{i}"><!-- <a href="/draft">draft</a> -->'
                      f'<a href="/docs/{name}?v={version}&amp;lang=en" class="docs">'
                      f'<b>{name}</b> &#183; {version}</a>'
                      f'<input type="checkbox" name="install" value="{name}">'
                      f'<button name="details" value="{i}">Show &amp; compare</button></article>\n')
            links.append({"href": f"/docs/{name}?v={version}&lang=en", "attrs": {"class": "docs"},
                          "text": f"{name} · {version}"})
            fields.append({"tag": "input", "attrs": {"type": "checkbox", "name": "install", "value": name}, "text": ""})
            fields.append({"tag": "button", "attrs": {"name": "details", "value": str(i)}, "text": "Show & compare"})
        out.write("</form></body></html>\n")
    return json.dumps({"links": links, "fields": fields}, ensure_ascii=False, separators=(",", ":")).encode()
