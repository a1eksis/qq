"""Generate the two input streams and compute the answer independently."""
import csv
import html
import json
import re
import tomllib
from random import Random

COLUMNS = ("service", "region", "status", "latency_ms", "bytes", "note")
HEADER = ",".join(COLUMNS)
POLICY = """# Status and latency alerts
title = 'Traffic <west> & "east" 東京'
region = 'eu'
min_status = 500
slow_ms = 750
include_slow = true
"""
INPUTS = ("policy.toml", "requests.csv", "events.ndjson")


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def escape(text):
    return html.escape(text).replace("&#x27;", "&#39;")


KEYS = set(COLUMNS)
FIELD = r'(?:[^,"\r\n]*|"(?:""|[^"])*")'
RECORD = re.compile(f"{FIELD}(?:,{FIELD}){{5}}")
INVALID_TEXT = re.compile(r"[\x00-\x1f\ud800-\udfff]")


def unsigned(s):
    if not s.isascii() or not s.isdigit():
        raise ValueError
    return int(s.lstrip("0") or "0")


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def records(stream):
    for raw in stream:
        if raw.endswith(b"\n"):
            raw = raw[:-1].removesuffix(b"\r")
        yield raw


def read_rows(folder):
    with (folder / INPUTS[1]).open("rb") as stream:
        lines = records(stream)
        if next(lines, None) != HEADER.encode():
            raise ValueError("bad CSV header")
        for raw in lines:
            try:
                if len(raw) > 8192:
                    raise ValueError
                line = raw.decode()
                # Python's strict mode accepts bare fields containing a quote.
                if not RECORD.fullmatch(line):
                    raise ValueError
                fields = next(csv.reader([line], strict=True))
                for i in (0, 2, 3, 4):
                    fields[i] = unsigned(fields[i])
                yield fields
            except (ValueError, csv.Error):
                yield None
    with (folder / INPUTS[2]).open("rb") as stream:
        for raw in records(stream):
            try:
                if len(raw) > 8192:
                    raise ValueError
                row = json.loads(raw.decode(), parse_int=unsigned, object_pairs_hook=unique)
                if type(row) is not dict or row.keys() != KEYS:
                    raise ValueError
                yield [row[key] for key in COLUMNS]
            except (ValueError, RecursionError):
                yield None


def valid(fields):
    if not fields:
        return False
    service, region, status, latency, size, note = fields
    return (all(type(n) is int for n in (service, status, latency, size))
            and 1 <= service <= 10**9 and 100 <= status <= 599
            and 0 <= latency <= 86400000 and 0 <= size <= 10**9
            and type(region) is str and not INVALID_TEXT.search(region) and 1 <= len(region.encode()) <= 32
            and type(note) is str and not INVALID_TEXT.search(note) and len(note.encode()) <= 256)


def reference(folder):
    policy = tomllib.loads((folder / INPUTS[0]).read_text(encoding="utf8"))
    totals = {}
    count = invalid = selected = 0
    for fields in read_rows(folder):
        count += 1
        if not valid(fields):
            invalid += 1
            continue
        service, region, status, latency, size, note = fields
        if region != policy["region"]:
            continue
        if status < policy["min_status"] and not (policy["include_slow"] and latency >= policy["slow_ms"]):
            continue
        selected += 1
        if service not in totals:
            totals[service] = dict(service=service, hits=0, bytes=0, worst_ms=0, note=note)
        item = totals[service]
        item["hits"] += 1
        item["bytes"] += size
        item["worst_ms"] = max(item["worst_ms"], latency)
    title = policy["title"]
    doc = dict(title=title, rows=count, invalid=invalid, selected=selected,
               services=[totals[i] for i in sorted(totals)])
    table = [f"<table><caption>{escape(title)}</caption>"]
    for item in doc["services"]:
        cells = "".join(f"<td>{escape(str(value))}</td>" for value in item.values())
        table.append(f"<tr>{cells}</tr>")
    return (compact(doc) + "\n" + "".join(table) + "</table>\n").encode()


def small(folder, policy, csv_rows, events, header=HEADER):
    folder.mkdir(parents=True, exist_ok=True)
    data = (policy, "\r\n".join([header, *csv_rows]) + "\r\n", "\n".join(events))
    for name, value in zip(INPUTS, data):
        (folder / name).write_bytes(value.encode())


def controls(root):
    # The first group spans both sources. The last line has no newline.
    first = dict(service=42, region="eu", status=500, latency_ms=750, bytes=12, note='a,"b"')
    line = compact(first)
    other = dict(first, service=7, note='繁體 <x> & "y" \\')
    cases = {}
    cases["smoke"] = (POLICY, [
        '42,eu,500,70,400,"<x ""q"">, café & y\'s"',
        '2,eu,200,750,8,"slow, ok"', '3,us,500,0,0,other', '0,eu,500,750,12,no',
        '07,eu,200,749,0001,', '9,eu,400,3,2,"unfinished',
    ], [compact(dict(reversed(list(other.items())))), line, line + " trailing",
        compact(dict(first, status="500")), compact(dict(first, note=None))])
    cases["empty"] = (POLICY, [], [])
    reordered = "\r\n".join(reversed(POLICY.replace("Traffic", "# Traffic =").splitlines()))
    cases["reordered"] = (reordered, ["003,eu,500,0,42,valid"], [line])
    cases["disabled"] = (POLICY.replace("true", "false").replace("\n", "\r\n"),
                         ["1,eu,499,750,400,below", "3,eu,100,86400000,30,max"],
                         [compact(dict(first, status=499)), line])
    cases["bounds"] = (POLICY, [
        '1,eu,100,86400000,1000000000,', '1000000000,eu,599,0,0,"ok"',
        '1,eu,599,86400001,0,late', '1,eu,600,751,9,above', '1,eu,99,750,50,low',
        '1,,500,0,100,region', '1,us,500,0,-1,filtered', '1,eu,503,0,1,extra,column',
        '1,eu,503,0,1', '1,eu,503,0,1,"hi"x', '1,eu,503,0,1,' + 'é' * 129,
        '1,eu,503,0,1,' + 'z' * 256, '000001,eu,500,0,00030,zeroes',
    ], [line[:-1], 'null', '[]', '{"status":500}', compact(dict(first, service=True)),
        compact(dict(first, latency_ms=2.5)), compact(dict(first, bytes=10**9 + 1)),
        compact(dict(first, status=500.0)), compact(dict(first, more=False)),
        compact(dict(first, region='x' * 33)), compact(dict(first, note='é' * 129)),
        compact(dict(first, service=99, note='é' * 128)), compact(dict(first, service=10**9 + 1)),
        compact(dict(first, service=1, bytes=10**9))] + [compact(dict(first, bytes=10**9))] * 6)
    for name, args in cases.items():
        folder = root / name
        small(folder, *args)
        yield folder, reference(folder)
    # Count oversized records once, then keep the next one. Include a valid
    # 8192-byte JSON record and an otherwise identical one over the limit.
    folder = root / "recovery"
    small(folder, POLICY, [], [])
    csv_ok = b'42,eu,501,4,19,ok'
    json_ok = line.encode()
    for name, good in zip(INPUTS[1:], (csv_ok, json_ok)):
        sentinel = b"ok" if name == INPUTS[1] else b'a,'
        rows = [good.replace(sentinel, b"\x80"), good.replace(sentinel, b"\x01"),
                good.replace(sentinel, b"\xc0\xaf"), good.replace(sentinel, b"\xed\xa0\x80"),
                good.replace(sentinel, b"\xf4\x90\x80\x80"), good.replace(sentinel, b"\xf4\x8f\xbf\xbf"),
                b"x" * 131081, good, b"", b"x" * 65535, good]
        if name == INPUTS[1]:
            rows += [b'42,eu,507,5,0,a"b', b'"5","eu","500","750","1",""']
        else:
            rows += [good.replace(sentinel, b"\\u0000"), good.replace(sentinel, b"\\t"),
                     good.ljust(8192), good.ljust(8193), good]
        with (folder / name).open("ab") as stream:
            stream.write(b"\r\n".join(rows))
    yield folder, reference(folder)
    # Put the CR of an exact-limit record at the end of a read buffer.
    # A zero-padded CSV number permits a valid record this long.
    folder = root / "record-cap"
    small(folder, POLICY, [], [])
    csv_exact = b"3,eu,503,0,17,edge".rjust(8192, b"0")
    json_exact = json_ok.ljust(8192)
    for name, exact, over, tail in (
        (INPUTS[1], csv_exact, b"0" + csv_exact, csv_ok),
        (INPUTS[2], json_exact, json_exact + b" ", json_ok),
    ):
        with (folder / name).open("ab") as stream:
            padding = b"x" * (65536 - stream.tell() - len(exact) - 2)
            stream.write(padding + b"\n" + exact + b"\r\n" + over + b"\r\n" + tail)
    yield folder, reference(folder)
    # Reject duplicate names after unescaping. Leave literal backslashes intact.
    folder = root / "escapes"
    small(folder, POLICY, [], [
        line[:-1] + ',"bytes":3}', line[:-1] + r',"n\u006fte":"duplicate"}',
        line.replace("note", r"n\u006fte"), line.replace("a,", r"\ud83d"),
        line.replace("a,", r"\udc00"), line.replace("a,", r"\ud83dX\ude00"),
        compact(dict(first, service=5, note="\\ud83d:\ufffd")),
        compact(dict(first, service=6, note="😀")).replace("😀", r"\uD83D\uDE00"),
    ])
    yield folder, reference(folder)
    folder = root / "bare-cr"
    small(folder, POLICY, [], [])
    with (folder / INPUTS[1]).open("ab") as stream:
        stream.write(b"\r" + csv_ok + b"\n" + csv_ok + b"\r")
    yield folder, reference(folder)
    folder = root / "bad-comment"
    small(folder, POLICY, [], [])
    (folder / INPUTS[0]).write_bytes(b"# \xff\n" + POLICY.encode())
    yield folder, None
    bad = {"comment-control": "# \x01\n" + POLICY, "comment-cr": "# a\rb\n" + POLICY,
           "negative-zero": POLICY.replace("750", "-0"), "separator": POLICY.replace("750", "7_50"),
           "basic-string": POLICY.replace("'eu'", '"eu"'), "inline": POLICY.replace("500", "500 # threshold"),
           "nonliteral-flag": POLICY.replace("true", "'true'"), "quoted": POLICY.replace("500", "'500'"),
           "range": POLICY.replace("500", "600"),
           "boolean": POLICY.replace("true", "1"), "duplicate": POLICY + "region = 'us'\n",
           "missing": POLICY.split("slow_ms")[0], "extra": POLICY + "ignored = 1\n",
           "float": POLICY.replace("750", "750.0"), "empty_title": POLICY.replace(POLICY.splitlines()[1], "title = ''"),
           "oversize": POLICY + "#" + "x" * 4096, "header": POLICY}
    for name, text in bad.items():
        folder = root / name
        small(folder, text, [], [line], header="wrong" if name == "header" else HEADER)
        yield folder, None


def generate(folder, rows, services, seed):
    """Independent random draws, mixed formats, reordered keys and rare bad records."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / INPUTS[0]).write_bytes(POLICY.encode())
    rng = Random(seed)
    notes = ("", "edge", "api/gateway", "slow, retry", "queue & cache", 'say "hello"',
             "p<7 & x>'", "café 東京", "node\\worker", "canary", "worker-7", "task " * 32)
    regions = ("eu", "us", "eu", "ap", "eu", "us", "eu", "na")
    statuses = (200, 200, 201, 202, 204, 303, 400, 404, 429, 499, 500, 502, 503, 599)
    for is_csv, name, n in [(True, INPUTS[1], rows // 2), (False, INPUTS[2], rows - rows // 2)]:
        with (folder / name).open("w", newline="", encoding="utf8") as stream:
            if is_csv:
                writer = csv.writer(stream, lineterminator="\r\n")
                writer.writerow(COLUMNS)
            for i in range(n):
                # Service identifiers are sparse and both sources use the same pool.
                service = 1 + (rng.randrange(services) * 104729) % 999999937
                record = [service, rng.choice(regions), rng.choice(statuses),
                          rng.randrange(1201), rng.randrange(1 << 20), rng.choice(notes)]
                if i % 503 == 17:
                    record[2] = 600
                if i % 991 == 22:
                    record[3] = -1
                if is_csv:
                    if i % 673 == 39:
                        stream.write('42,eu,503,875,256,"bad"suffix\r\n')
                    else:
                        writer.writerow(record)
                else:
                    obj = dict(zip(COLUMNS, record))
                    if i % 3 == 1:
                        obj = dict(reversed(list(obj.items())))
                    if i % 1277 == 95:
                        obj["bytes"] = "256"
                    suffix = " trailing" if i % 863 == 17 else ""
                    stream.write(compact(obj) + suffix + "\n")
    return reference(folder)
