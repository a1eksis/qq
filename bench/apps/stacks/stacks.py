import sys
from collections import Counter

own = Counter()
with open(sys.argv[1], "rb") as profile:
    for line in profile:
        path, count = line.rsplit(b" ", 1)
        own[path] += int(count)

# Expand each distinct stack once, regardless of how often it was sampled.
total = own.copy()
for path, samples in own.items():
    while (end := path.rfind(b";")) >= 0:
        path = path[:end]
        total[path] += samples

sys.stdout.buffer.writelines(
    b"%s\t%d\t%d\n" % (path, total[path], own[path]) for path in sorted(total)
)
