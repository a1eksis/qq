import json

DATA = '{"id":1,"kind":"job","cost":175,"ok":true}\n{"id":2,"kind":"job","cost":400,"ok":false}\n{"ok":true,"id":3,"cost":250,"kind":"io"}\n{"id":4,"cost":90,"kind":"net","ok":true}\n{"id":5,"kind":"job","ok":false,"cost":999}\n{"kind":"cpu","cost":610,"ok":true,"id":6}\n{"id":7,"kind":"job","cost":0,"ok":true}\n{"ok":true,"cost":315,"id":8,"kind":"db"}\n'

def extract(src: str):
    total = 0
    hits = 0
    for line in src.splitlines():
        obj = json.loads(line)
        if obj.get("ok"):
            total += obj.get("cost", 0)
            hits += 1
    return total, hits

total = 0
hits = 0
for _ in range(40_000):
    s, h = extract(DATA)
    total += s
    hits += h
print(total * 1000 + hits)
