CAP = 256
MASK = 255
U64 = (1 << 64) - 1

class Ring:
    def __init__(self):
        self.data = [0] * CAP
        self.head = 0
        self.tail = 0
        self.length = 0

    def push(self, v: int) -> bool:
        if self.length >= CAP:
            return False
        self.data[self.tail] = v
        self.tail = (self.tail + 1) & MASK
        self.length += 1
        return True

    def pop(self):
        if self.length == 0:
            return None
        v = self.data[self.head]
        self.head = (self.head + 1) & MASK
        self.length -= 1
        return v

def run_ring(n: int) -> int:
    r = Ring()
    acc = 0
    for i in range(n):
        v = (i * 2654435761) & 0xffffffff
        if not r.push(v):
            x = r.pop()
            if x is not None:
                acc = ((acc * 31) & U64) ^ x
            r.push(v)
        if (i & 1) == 1:
            x = r.pop()
            if x is not None:
                acc = ((acc * 31) & U64) ^ x
    return acc ^ r.length

print(run_ring(1_000_000))
