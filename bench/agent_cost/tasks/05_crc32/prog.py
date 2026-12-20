import zlib

buf = bytes(((i * 37 + 17) & 255) for i in range(4096))
c = 0
for _ in range(1024):
    c = zlib.crc32(buf, c)
print(c & 0xffffffff)
