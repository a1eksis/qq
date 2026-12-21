import struct
import sys
from array import array


def distances(grid, stride):
    """The pending costs lie between the current cost and current + 9."""
    cost = array("I", [0xFFFFFFFF]) * len(grid)
    buckets = [[] for _ in range(10)]
    start = stride + 1
    cost[start] = 0
    grid[start] = 0
    buckets[0].append(start)
    distance = 0
    pending = 1
    while pending:
        bucket = buckets[distance % 10]
        while bucket:
            cell = bucket.pop()
            pending -= 1
            for neighbor in (cell - 1, cell + 1, cell - stride, cell + stride):
                weight = grid[neighbor]
                if not weight:
                    continue
                # Every way into this cell costs the same, so first discovery is final.
                grid[neighbor] = 0
                candidate = distance + weight
                cost[neighbor] = candidate
                buckets[candidate % 10].append(neighbor)
                pending += 1
        distance += 1
    return cost


def main():
    with open(sys.argv[1], "rb") as terrain:
        data = terrain.read()
    width, height = struct.unpack_from("<II", data)
    if not (1 <= width <= 2048 and 1 <= height <= 2048 and len(data) == 8 + width * height):
        raise ValueError("invalid terrain size")

    # A blocked border keeps row ends from connecting.
    stride = width + 2
    grid = bytearray(stride * (height + 2))
    for y in range(height):
        src = 8 + y * width
        dst = (y + 1) * stride + 1
        grid[dst:dst + width] = data[src:src + width]

    cost = distances(grid, stride)
    output = array("I")
    for y in range(height):
        row = (y + 1) * stride + 1
        output.extend(cost[row:row + width])
    if sys.byteorder != "little":
        output.byteswap()
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()
