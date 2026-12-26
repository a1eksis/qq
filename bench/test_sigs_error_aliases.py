"""Check imported error sets in syntax-only signature JSON."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(qq, std, work):
    environ = dict(os.environ, QQ_STD=str(std))

    def case(name, sources):
        root = work / name
        root.mkdir()
        for filename, source in sources.items():
            path = root / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source, encoding="utf-8")
        return root

    def sigs(root, *args, roots=("main.qq",), timed=False):
        flags = ["--timings"] if timed else []
        proc = subprocess.run(
            [qq, "sigs", "--json", "--no-deps", *flags, *args, *roots],
            cwd=root, env=environ, capture_output=True, text=True, timeout=20,
        )
        assert proc.returncode == 0, (root, args, proc.returncode, proc.stderr, proc.stdout)
        if timed:
            assert "check=0.00ms" in proc.stderr, (root, proc.stderr)
        else:
            assert not proc.stderr, (root, proc.stderr)
        return json.loads(proc.stdout)["modules"]

    def errors(module, name="probe"):
        row = next(f for f in module["fns"] if f["name"] == name)
        return row["errs"], row.get("err_payloads")

    root = case("selective", {
        "main.qq": "import faults: Routine\nprobe() uint!Routine-timeout: fail retry\n"
                   "template<T>(x T) uint!Routine-timeout: 1\n",
        "faults.qq": "type Routine=retry|timeout\n",
    })
    for flags in ((), ("--layout",), ("--no-std",)):
        main, = sigs(root, *flags)
        assert main["name"] == "main" and errors(main) == (["retry"], None), main
    main, fault = sigs(root, roots=("main.qq", "faults.qq", "./faults.qq"))
    assert errors(main) == (["retry"], None), main
    assert errors(main, "template") == (["Routine"], None), main
    assert fault["err_aliases"][0]["tags"] == ["retry", "timeout"], fault

    root = case("derived", {
        "main.qq": "import faults: Routine\ntype Reduced=Routine-timeout-ignored\n"
                   "probe() uint!Reduced: 1\npkg hidden() uint!Routine-retry-ignored: 1\n"
                   "trim() uint!retry|timeout-Reduced: fail timeout\n",
        "faults.qq": "import base: Base\ntype Routine=Base|timeout(byte)\n",
        "base.qq": "type Base=retry(uint)|ignored\n",
    })
    main, = sigs(root, "--lines")
    assert main["file"] == "main.qq", main
    alias, = main["err_aliases"]
    assert alias == {"name": "Reduced", "tags": ["retry"],
                     "err_payloads": {"retry": "uint"}, "line": 2}, alias
    assert errors(main) == (["retry"], {"retry": "uint"}), main
    assert errors(main, "hidden") == (["timeout"], {"timeout": "byte"}), main
    assert errors(main, "trim") == (["timeout"], None), main
    public, = sigs(root, "--pub")
    assert {f["name"] for f in public["fns"]} == {"probe", "trim"}, public

    root = case("qualified", {
        "main.qq": 'import "west/faults.qq" as chosen\n'
                   "probe() uint!chosen.Routine-timeout: fail west\n",
        "east/faults.qq": "type Routine=east|timeout\n",
        "west/faults.qq": "type Routine=west|timeout\n",
    })
    main, east = sigs(root, roots=("main.qq", "east/faults.qq"))
    assert errors(main) == (["west"], None), main
    assert east["err_aliases"][0]["tags"] == ["east", "timeout"], east
    main, east, west = sigs(root, roots=("main.qq", "east/faults.qq", "west/faults.qq"))
    assert errors(main) == (["west"], None), main
    assert east["name"] == west["name"] == "faults", (east, west)
    assert west["err_aliases"][0]["tags"] == ["timeout", "west"], west

    root = case("peer", {
        "main.qq": "probe() uint!faults.Routine-timeout: fail retry\n",
        "faults.qq": "type Routine=retry|timeout\n",
    })
    main, = sigs(root)
    assert errors(main) == (["retry"], None), main

    root = case("shadow", {
        "main.qq": "import faults.*\ntype Routine=busy|timeout\n"
                   "probe() uint!Routine-timeout: fail busy\n"
                   "other() uint!Foreign-timeout: fail retry\n",
        "faults.qq": "type Routine=retry|timeout\ntype Foreign=retry|timeout\n",
    })
    main, = sigs(root)
    assert errors(main) == (["busy"], None) and errors(main, "other") == (["retry"], None), main

    root = case("no_body_check", {
        "main.qq": "import faults: Routine\nprobe() uint!Routine-timeout: fail retry\n",
        "faults.qq": "type Routine=retry|timeout\nbroken() uint: unknown_name\n",
    })
    main, = sigs(root)
    assert errors(main) == (["retry"], None), main

    root = case("missing", {
        "main.qq": "import faults: Routine\nprobe() uint!Routine-timeout: fail retry\n",
    })
    main, = sigs(root)
    assert errors(main) == (["Routine"], None), main

    root = case("syntax_only", {
        "main.qq": "import faults: Unrelated\nprobe() uint!retry: fail retry\n",
    })
    main, = sigs(root, timed=True)
    assert errors(main) == (["retry"], None), main

    root = case("sdk", {
        "main.qq": "import std/kv: KvErr\nprobe() uint!KvErr-corrupt: fail badkey\n",
    })
    main, = sigs(root, "--no-std")
    assert errors(main) == (["badkey", "badmagic", "io", "toolarge"], None), main


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=lambda s: Path(s).resolve(), required=True)
    parser.add_argument("--std", type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-sigs-aliases-") as root:
        check(args.qq, args.std, Path(root))
    print("signature error alias checks passed")


if __name__ == "__main__":
    main()
