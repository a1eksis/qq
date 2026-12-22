"""Owner-field lifetimes and fail-closed indexed self-view stores."""
from pathlib import Path
from . import Case

_ROOT = Path(__file__).resolve().parents[2] / "tests/cases/owned_fields"
CASES = [
    Case("owned_fields_" + p.stem, "temporal", "check",
         "pass" if p.stem.startswith("valid_") else "err:E122" if p.stem.endswith("_return") else "err:E130",
         p.read_text(), selfhost_strict=True, allow_extra=("E123",) if p.stem.endswith("_return") else ())
    for p in sorted(_ROOT.glob("*.qq"))
]
