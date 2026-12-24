#!/usr/bin/env python3
"""Check that kernel checksums reject whitespace-corrupted output."""

import tempfile
from pathlib import Path

from measure import bench_kernel


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="qq-measure-") as directory:
        root = Path(directory)
        bad = root / "bad.py"
        bad.write_text("#!/usr/bin/env python3\nprint(' 9505040092296301030')\n")
        bad.chmod(0o755)
        try:
            bench_kernel("mix_work", {"bad": str(bad)}, runs=1)
        except AssertionError:
            pass
        else:
            raise RuntimeError("accepted a leading-space checksum")

        good = root / "good.py"
        good.write_text("#!/usr/bin/env python3\nprint('9505040092296301030')\n")
        good.chmod(0o755)
        bench_kernel("mix_work", {"good": str(good)}, runs=1)
    print("PASS exact benchmark checksum validation")


if __name__ == "__main__":
    main()
