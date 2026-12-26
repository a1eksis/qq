#!/usr/bin/env python3
"""Smoke-test HTTP TLS handshakes through Stage 0 and Selfhost native runs."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from test_tls_webpki import AES128, CLIENT, IP, keypair, sign

ROOT = Path(__file__).resolve().parents[1]


def make_certificates(tmp: Path) -> None:
    os.chdir(tmp)
    ca = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign"
    leaf = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\nsubjectAltName=IP:" + IP)
    keypair("root", "prime256v1")
    sign("root", None, ca, "sha256")
    keypair("leaf", "prime256v1")
    sign("leaf", "root", leaf, "sha256")


def run_handshake(server: Path, binary: Path, temp: Path, host: str, result: str) -> None:
    config = temp / f"{result}.cnf"
    config.write_text("openssl_conf=app\n[app]\nssl_conf=ssl\n[ssl]\nsystem_default=policy\n"
                      f"[policy]\nCiphersuites={AES128}\n", encoding="utf-8")
    environment = {"PATH": os.environ.get("PATH", os.defpath), "OPENSSL_CONF": str(config)}
    subprocess.run(
        [sys.executable, "-I", "-B", str(server), "--serve", str(binary), AES128,
         "leaf", "root.pem", host, result],
        cwd=temp,
        env=environment,
        check=True,
        timeout=25,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target" / "release" / "qqc")
    args = parser.parse_args()
    env = {**os.environ, "QQ_STD": str(ROOT / "std")}
    with tempfile.TemporaryDirectory(prefix="qq_tls_native_") as folder:
        temp = Path(folder)
        source = temp / "client.qq"
        source.write_text(CLIENT, encoding="utf-8")
        server = Path(__import__("test_tls_webpki").__file__).resolve()
        original = Path.cwd()
        try:
            make_certificates(temp)
        finally:
            os.chdir(original)
        for label, compiler in (("Stage 0", args.qqc), ("Selfhost", args.qq)):
            binary = temp / f"{label.lower().replace(' ', '_')}_client"
            subprocess.run(
                [str(compiler.resolve()), "build", "--release", "-t", "native", "-o", str(binary), str(source)],
                cwd=ROOT,
                env=env,
                check=True,
                timeout=90,
            )
            run_handshake(server, binary, temp, IP, "accept")
            run_handshake(server, binary, temp, "wrong.example.test", "reject")
            print(f"PASS {label} native HTTP TLS accept and hostname rejection", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
