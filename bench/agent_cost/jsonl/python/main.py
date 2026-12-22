import json
import sys

total = count = 0
with open(sys.argv[1], encoding="utf-8") as records:
    for line in records:
        record = json.loads(line)
        if record["ok"]:
            total += record["cost"]
            count += 1

print(total, count)
