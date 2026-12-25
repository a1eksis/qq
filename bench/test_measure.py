#!/usr/bin/env python3
"""Check that kernel checksums reject whitespace-corrupted output."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from measure import bench_kernel, peak_rss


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
    time_bin = shutil.which("time")
    if sys.platform == "linux" and time_bin:
        version = subprocess.run(
            [time_bin, "--version"], capture_output=True, text=True, check=False
        )
        if "gnu time" in version.stdout.lower():
            size = 64 * 1024 * 1024
            held = bytearray(size)
            for offset in range(0, size, 4096):
                held[offset] = 1
            child_rss = peak_rss(["/bin/true"])
            if child_rss is None or child_rss >= size // 2:
                raise RuntimeError(f"parent RSS contaminated child measurement: {child_rss}")
    print("PASS checksum and parent-independent RSS validation")


if __name__ == "__main__":
    main()
