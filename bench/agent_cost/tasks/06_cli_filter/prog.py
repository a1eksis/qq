import sys

LOGS = "2026-12-20 INFO boot ok\n2026-12-20 WARN cache miss key=42\n2026-12-20 ERROR disk full dev=0\n2026-12-20 INFO req path=/v1 ms=3\n2026-12-20 WARN slow query ms=410\n2026-12-20 ERROR timeout peer=10\n2026-12-20 INFO gc skipped\n2026-12-20 WARN retry count=2\n2026-12-20 INFO shutdown clean\n2026-12-20 ERROR auth denied user=7\n"

def filter_logs(src: str, needle: str):
    lines = 0
    chars = 0
    for line in src.splitlines():
        if needle in line:
            lines += 1
            chars += len(line)
    return lines, chars

needle = sys.argv[1] if len(sys.argv) > 1 else "WARN"
reps = int(sys.argv[2]) if len(sys.argv) > 2 else 25_000
tl = 0
tc = 0
for _ in range(reps):
    l, c = filter_logs(LOGS, needle)
    tl += l
    tc += c
print(tl * 100_000 + tc)
