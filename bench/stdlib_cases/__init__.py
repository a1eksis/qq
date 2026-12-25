"""Shared input for the standard library and sanitizer runners."""
from dataclasses import dataclass
from pathlib import Path


@dataclass
class TortureCase:
    group: str
    name: str
    code: str
    single_threaded: bool = True
    timeout_s: float = 10.0
    expected_severity: str = "P1_CORRUPTION"
    skip_interp: bool = False  # True for heavy loops that are slow in interp
    wave: int = 1
    args: tuple[str, ...] = ()

    def source(self, sandbox: Path) -> str:
        path = str(sandbox).replace("\\", "\\\\").replace('"', '\\"')
        return self.code.replace("{SANDBOX_DIR}", path.replace("\n", "\\n").replace("\r", "\\r"))
