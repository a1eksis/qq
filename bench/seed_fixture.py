"""Give a test either an isolated Stage 0 compiler or an explicit forwarding pair."""
import os
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]


def seed_copy(tmp: Path, qqc: Path, *, forward_to: Path | None = None) -> Path:
    # Stage 0 searches its directory and three ancestors for an SDK. Keep all four in tmp.
    suffix = ".exe" if os.name == "nt" else ""
    sdk = tmp / "sdk"
    seed = sdk / "target" / "release" / ("qqc" + suffix)
    seed.parent.mkdir(parents=True)
    shutil.copy(qqc, seed)
    if forward_to is not None:
        # The seed recognizes an SDK by std/math.qq. Each query sets its own QQ_STD.
        (sdk / "std").mkdir()
        (sdk / "bin").mkdir()
        shutil.copy(ROOT / "std/math.qq", sdk / "std")
        shutil.copy(forward_to, sdk / "bin" / ("qq" + suffix))
    return seed
