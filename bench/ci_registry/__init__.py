"""Each module supplies a list of (bench script stem, arguments) pairs via suites(c)."""
from importlib import import_module
from pathlib import Path
import sys

DIGEST_TARGETS = "interp-sh,interp-s0,c11,native,x86_64-linux,aarch64-linux,riscv64-linux,wasm32"

# Catch missing or truncated domains after the migration. Adding suites needs no central edit.
_MIN_SUITES = {"backends": 12, "packages": 16, "safety": 7, "scfg": 27, "stdlib": 13, "tooling": 13}


class Registry:
    def __init__(self, qq: str, qqc: str, tmp: Path):
        self.qq, self.qqc, self.tmp = qq, qqc, tmp
        self.sh = ("--qq", qq)
        self.both = (*self.sh, "--qqc", qqc)
        self.pair = ("--stage0", qqc, "--selfhost", qq)
        self.report = tmp / "soundness.json"

    def discover(self, jobs: dict[str, list[str]]) -> None:
        directory = Path(__file__).parent
        files = sorted(p for p in directory.glob("*.py") if p.name != "__init__.py")
        missing = _MIN_SUITES.keys() - {p.stem for p in files}
        if missing:
            raise ValueError(f"missing registry modules: {sorted(missing)}")
        for path in files:
            if not path.is_file() or not path.stem.isidentifier():
                raise ValueError(f"invalid registry module: {path}")
            rows = import_module(f".{path.stem}", __name__).suites(self)
            if not isinstance(rows, list) or not rows:
                raise ValueError(f"{path.name}: expected a nonempty suite list")
            minimum = _MIN_SUITES.get(path.stem, 1)
            if len(rows) < minimum:
                raise ValueError(f"{path.name}: expected at least {minimum} suites")
            for row in rows:
                if not isinstance(row, (list, tuple)) or len(row) != 2:
                    raise ValueError(f"{path.name}: invalid suite entry {row!r}")
                name, opts = row
                if not isinstance(name, str) or not name.isidentifier():
                    raise ValueError(f"{path.name}: invalid suite name {name!r}")
                if name in jobs or name in ("verify_marks", "examples", "STABILITY"):
                    raise ValueError(f"{path.name}: duplicate suite {name}")
                if not isinstance(opts, (list, tuple)) or not all(isinstance(x, str) for x in opts):
                    raise ValueError(f"{path.name}: invalid arguments for {name}")
                script = f"bench/{name}.py"
                if not (directory.parent / f"{name}.py").is_file():
                    raise ValueError(f"{path.name}: missing {script}")
                jobs[name] = [sys.executable, script, *opts]
