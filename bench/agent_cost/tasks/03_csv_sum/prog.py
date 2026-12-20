DATA = "101,east,420,ok\n102,west,150,skip\n103,north,bad,ok\n104,south,890,ok\n105,east,305,ok\n106,west,75,err\n107,north,1250,ok\n108,south,,ok\n109,east,640,ok\n110,west,95,ok\n"

def parse_csv(src: str):
    total = 0
    ok = 0
    for line in src.splitlines():
        parts = line.split(",")
        if len(parts) == 4 and parts[3] == "ok" and parts[2].isdigit():
            total += int(parts[2])
            ok += 1
    return total, ok

total = 0
count = 0
for _ in range(40_000):
    s, ok = parse_csv(DATA)
    total += s
    count += ok
print(total * 1000 + count)
