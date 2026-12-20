MOD = 1_000_000_007

def fib_sum(n: int) -> int:
    a, b, total = 0, 1, 0
    for _ in range(n):
        total += a
        if total >= MOD:
            total -= MOD
        c = a + b
        if c >= MOD:
            c -= MOD
        a, b = b, c
    return total

ans = 0
for k in range(10):
    ans = (ans + fib_sum(1_000_000 + k)) % MOD
print(ans)
