import sys
from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class Report:
    errors: int = 0
    total: int = 0
    times: list[int] = field(default_factory=list)


def main():
    reports = defaultdict(Report)
    with open(sys.argv[1], "rb") as data:
        for line in data:
            route, status, size, latency = line.split(b"\t")
            report = reports[route]
            if int(status) >= 500:
                report.errors += 1
            report.total += int(size)
            report.times.append(int(latency))

    for route, report in sorted(reports.items()):
        report.times.sort()
        n = len(report.times)
        ranks = [report.times[(n * p - 1) // 100] for p in (50, 95, 99)]
        print(route.decode("ascii"), n, report.errors, report.total, *ranks, sep="\t")


if __name__ == "__main__":
    main()
