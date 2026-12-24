#!/usr/bin/env python3
"""Check that stdlib benchmark output framing rejects extra whitespace."""

import tempfile
from pathlib import Path

from suite_all import _bench_timed_bin


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="qq-suite-") as directory:
        root = Path(directory)
        bad = root / "bad.py"
        bad.write_text("#!/usr/bin/env python3\nprint(' 1\\n123')\n")
        bad.chmod(0o755)
        try:
            _bench_timed_bin(str(bad), [], runs=1, warmup=0)
        except RuntimeError:
            pass
        else:
            raise RuntimeError("accepted a leading-space benchmark field")

        good = root / "good.py"
        good.write_text("#!/usr/bin/env python3\nprint('1\\n123')\n")
        good.chmod(0o755)
        med, minimum, checksum, nbytes = _bench_timed_bin(str(good), [], runs=1, warmup=0)
        if not med or not minimum or (checksum, nbytes) != ("123", 0):
            raise RuntimeError("rejected an exact benchmark result")
    print("PASS exact stdlib benchmark framing")


if __name__ == "__main__":
    main()
