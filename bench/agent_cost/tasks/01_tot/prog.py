def tot(p: float, q: float, r: float) -> float:
    s = p * q
    t = s * r
    return s + t

def run(n: int) -> int:
    acc = 0.0
    for i in range(n):
        p = 1.0 + (i % 100) * 0.25
        q = 1.0 + (i % 7)
        acc += tot(p, q, 0.0625)
    return int(acc * 64.0)

print(run(2_000_000))
