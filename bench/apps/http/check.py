"""The same wire and state checks for every qq-http implementation."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import HTTPConnection, parse_headers
import json
from socket import create_connection
import threading

HEADERS = {"Content-Type": "application/json"}


def require(condition, data):
    if not condition:
        raise ValueError(data)


def encode(**fields):
    return json.dumps(fields, separators=(",", ":")).encode("ascii")


def usage(account, region, units):
    return encode(account=account, region=region, units=units)


def totals(account, region, local, area):
    return encode(account=account, region=region, account_units=local, region_units=area)


def connection(port):
    return HTTPConnection("127.0.0.1", port, timeout=10)


def send(conn, body, status=200, method="POST", path="/usage", split=False):
    if split:
        conn.putrequest(method, path)
        conn.putheader("Content-Type", HEADERS["Content-Type"])
        conn.putheader("Content-Length", len(body))
        conn.endheaders(body[:7])
        conn.send(body[7:])
    else:
        conn.request(method, path, body, HEADERS)
    reply = conn.getresponse()
    data = reply.read()
    require(reply.version == 11 and reply.status == status, (method, path, body, reply.status, data))
    require(reply.getheader("Content-Type") == "application/json", reply.getheaders())
    require(reply.getheader("Content-Length") == str(len(data)), reply.getheaders())
    require(not reply.will_close, "server closed a keep-alive connection")
    return data


def check_pipeline(port):
    """Send several requests before reading replies and reuse the same socket."""
    a, r = 2, 3
    batch = ((usage(a, r, 5), 200, totals(a, r, 5, 5)),
             (usage(a, r, 0), 400, b"{}"),
             (usage(a, r, 17), 200, totals(a, r, 22, 22)))
    followup = (usage(a, r, 1), 200, totals(a, r, 23, 23))

    def request(body):
        head = (f"POST /usage HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n")
        return head.encode("ascii") + body

    with create_connection(("127.0.0.1", port), timeout=10) as conn, conn.makefile("rb") as reader:
        for group in (batch, (followup,)):
            conn.sendall(b"".join(request(body) for body, _, _ in group))
            for _, status, expected in group:
                line = reader.readline(1024)
                require(line.split(maxsplit=2)[:2] == [b"HTTP/1.1", str(status).encode("ascii")], line)
                headers = parse_headers(reader)
                require(headers.get("Content-Type") == "application/json", headers.items())
                require(headers.get("Content-Length") == str(len(expected)), headers.items())
                actual = reader.read(len(expected))
                require(actual == expected, (actual, expected))


def contract(port):
    """Compare both counters byte for byte and check atomicity across clients."""
    digest = sha256()
    conn = connection(port)

    def check(expected, *args, **kw):
        actual = send(conn, *args, **kw)
        require(actual == expected, (actual, expected))
        digest.update(actual + b"\n")

    first = usage(1, 64, 7)
    try:
        check(totals(1, 64, 7, 7), first, split=True)
        check(b"{}", first, 400, method="PUT")
        check(b"{}", first, 400, path="/usage?x")
        for bad in (b'{', b'[1,64,9]', b'{"region":64,"units":3}', usage(1, 64, "8"), usage(0, 64, 5),
                    usage(1, 65, 9), usage(1, 64, 0), usage(1, 64, 1_000_001)):
            check(b"{}", bad, 400)
        check(totals(1, 1, 24, 17), b' { "units": 17, "note": true, "region": 1, "account": 1 } ')
        check(totals(64, 64, 1_000_000, 1_000_007), usage(64, 64, 1_000_000))
        check(totals(1, 64, 31, 1_000_014), first)
    finally:
        conn.close()

    check_pipeline(port)

    # Each request gets one distinct total per counter. The two increments can interleave.
    barrier = threading.Barrier(8, timeout=10)

    def batch(_):
        client = connection(port)
        try:
            client.connect()
            barrier.wait()
            return [send(client, usage(7, 23, 3)) for _ in range(32)]
        finally:
            client.close()

    local, area = Counter(), Counter()
    with ThreadPoolExecutor(8) as pool:
        for replies in pool.map(batch, range(8)):
            for message in replies:
                record = json.loads(message)
                a, b = record["account_units"], record["region_units"]
                require(message == totals(7, 23, a, b), message)
                local[a] += 1
                area[b] += 1
    require(local == area == Counter(range(3, 769, 3)), "lost, duplicate or misrouted increments")
    for n in sorted(local):
        digest.update(totals(7, 23, n, n) + b"\n")
    return digest.hexdigest()


def workload(profile, r):
    """Return disjoint account and region pairs with one increment size per pair."""
    if profile == "hot":
        return [(1 + 13 * r % 64, 1 + (37 * r + 7) % 64, 19 + 47 * r % 997)]
    require(profile == "spread", profile)
    # Two permutations of 10..63 keep request and identifier widths fixed.
    return [(10 + (13 * i + 5 * r) % 54, 10 + (17 * i + 37 * r + 7) % 54, 100 + (13 * i + 47 * r) % 900)
            for i in range(54)]


def bodies(tasks):
    return b"".join(usage(*t) + b"\n" for t in tasks)


def probe(port, tasks, count=0):
    """Seed or verify every pair through two independent sentinel counters."""
    a, r, _ = tasks[0]
    other_a, other_r = (a % 64 + 1, r % 64 + 1) if len(tasks) == 1 else (1, 1)
    conn = connection(port)
    hits = []
    try:
        for index, (account, region, units) in enumerate(tasks, 1):
            first = send(conn, usage(account, other_r, 23))
            second = send(conn, usage(other_a, region, 89))
            step = index + (len(tasks) if count else 0)
            local, area = (46, 178) if count else (23, 89)
            n = (json.loads(first)["account_units"] - local) // units
            require(0 <= n <= count, (account, n))
            require(first == totals(account, other_r, local + n * units, 23 * step), first)
            require(second == totals(other_a, region, 89 * step, area + n * units), second)
            hits.append(n)
    finally:
        conn.close()
    require(sum(hits) == count, (hits, count))
    return hits


def digit_bytes(n, offset, step):
    # Each decimal column contributes one byte from its first appearance onward.
    column, size = 1, 0
    while column <= offset + n * step:
        first = max(1, (column - offset + step - 1) // step)
        size += n + 1 - first
        column *= 10
    return size


def response_bytes(tasks, hits, count):
    # Independent atomics can interleave. Summed decimal lengths are invariant.
    require(len(tasks) == len(hits) and sum(hits) == count, "invalid per-pair request counts")
    total = 0
    for (a, r, units), n in zip(tasks, hits):
        require(type(n) is int and n > 0, (a, r, n))
        total += n * (len(totals(a, r, 0, 0)) - 2)
        total += digit_bytes(n, 23, units) + digit_bytes(n, 89, units)
    return total
