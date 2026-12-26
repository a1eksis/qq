#!/usr/bin/env python3
"""Exercise the native TLS 1.3 client with OpenSSL certificates and a local HTTP/1.1 peer."""

import argparse
import os
import select
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
AES128 = "TLS_AES_128_GCM_SHA256"
AES256 = "TLS_AES_256_GCM_SHA384"
CHACHA = "TLS_CHACHA20_POLY1305_SHA256"
IP = "127.0.0.1"
CLIENT = r'''
import std/http
import std/os
import std/str
import std/tls_net

main() int uses io alloc net:
 host=os.argv(1); port=str.parse_u64(os.argv(2))?
 reject=os.argv(4)=="reject"
 ip=if host=="localhost"||host=="127.0.0.1": "" else: "127.0.0.1"
 stream=tls_net.dial_webpki_timeout(host,port,os.argv(3),5000,ip) !badcert { if reject: return 0; return 2 }
 if reject: return 3
 hdr="Authorization: Example local\r\nContent-Type: text/plain"
 post=http.send_tls_timeout(&stream,"POST",host,port,"/upload",hdr,"hello",64,5000,false,none,true)?
 if post.status!=201||post.body()!="created"||!post.should_keep_alive(): return 4
 get=http.send_tls(&stream,"GET",host,port,"/status","X-Check: ok","",64)?
 if get.status!=200||get.body()!="verified": return 5
 if value=get.header("X-Request"): if value=="2": return 0
 6
'''


ORACLE = r'''
import std/bytes: read_u16_be
import std/fs
import std/os
import std/_tls_aes
import std/_tls_ecdsa
import std/_tls_p384
import std/_tls_rsa
import std/_tls_verify

_signature(kind byte,spki,msg,sig str) bool:
 if kind==9: return _tls_p384.verify_certificate_signature_sha256(msg,sig,spki)
 if kind==8: return _tls_verify.verify_certificate_verify_spki(spki,sig,msg)
 if kind==1: return _tls_rsa.verify_pss_sha256(spki,msg,sig)
 if kind==2: return _tls_rsa.verify_sha256_pkcs1(msg,sig,spki)
 if kind==3: return _tls_ecdsa.verify_sha256(spki,msg,sig)
 if kind==4: return _tls_p384.verify_sha384(spki,msg,sig)
 if kind==5: return _tls_ecdsa.verify_sha384(spki,msg,sig)
 if kind==6: return _tls_rsa.verify_sha384_pkcs1(msg,sig,spki)
 kind==7&&_tls_rsa.verify_sha512_pkcs1(msg,sig,spki)

main() int uses io alloc:
 use file=fs.read_limit(os.argv(1),1048576)?
 data=file.as_str(); pos=0
 while pos<data.len:
  kind=data[pos]; pos++
  parts str[6]
  for i..6:
   n=read_u16_be(data,pos); pos+=2
   parts[i]=data[pos..pos+n]; pos+=n
  if kind!=0:
   if !_signature(kind,parts[0],parts[1],parts[2]): return 1
   for i in 3..6:
    if parts[i].len>0&&_signature(kind,parts[0],parts[1],parts[i]): return 2
   continue
  tag byte[16]; out byte[16640]; n=parts[3].len
  _tls_aes.seal(parts[0],parts[1],parts[2],parts[3],out[..n],tag[..])?
  if out[..n] as str!=parts[4]||tag[..] as str!=parts[5]: return 3
  tag[0]^=1; rejected=false
  _tls_aes.open(parts[0],parts[1],parts[2],parts[4],tag[..] as str,out[..n]) !badtag: rejected=true
  if !rejected||out[..n] as str!=parts[4]: return 4
  _tls_aes.open(parts[0],parts[1],parts[2],parts[4],parts[5],out[..n])?
  if out[..n] as str!=parts[3]: return 5
 0
'''


def vectors():
    import random

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    rand = random.Random(8446).randbytes
    for key_size in (16, 32):
        for size in (0, 1, 15, 16, 17, 63, 64, 65, 1023, 16384, 16624):
            key, nonce, plain = rand(key_size), rand(12), rand(size)
            for ad_size in (0, 5, 16, 19):
                aad = rand(ad_size)
                ct = AESGCM(key).encrypt(nonce, plain, aad)
                yield 0, (key, nonce, aad, plain, ct[:-16], ct[-16:])

    def signed(kind, sk, msg, method):
        spki = sk.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        sig = sk.sign(msg, *method)
        wrong = sig[:-1] + bytes([sig[-1] ^ 1])
        return kind, (spki, msg, sig, wrong, b"", b"")

    def framed(scheme, sig):
        body = scheme.to_bytes(2, "big") + len(sig).to_bytes(2, "big") + sig
        return b"\x0f" + len(body).to_bytes(3, "big") + body

    def certificate_verify(sk, scheme, digest, transcript):
        spki = sk.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        payload = b" " * 64 + b"TLS 1.3, server CertificateVerify\0" + transcript

        def frame(mgf, salt):
            pad = padding.PSS(mgf=padding.MGF1(mgf), salt_length=salt)
            return framed(scheme, sk.sign(payload, pad, digest))

        n = digest.digest_size
        wrong = hashes.SHA384() if n == 32 else hashes.SHA256()
        return 8, (spki, transcript, frame(digest, n), frame(wrong, n), frame(digest, n - 1), frame(digest, n + 1))

    sha = hashes.SHA256()
    pss = padding.PSS(mgf=padding.MGF1(sha), salt_length=32)
    for exponent, bits in [(3, 2048), (65537, 2049), (65537, 3072), (65537, 4096)]:
        sk = rsa.generate_private_key(exponent, bits)
        for scheme, digest in ((0x0804, sha), (0x0805, hashes.SHA384()), (0x0806, hashes.SHA512())):
            for width in (32, 48):
                yield certificate_verify(sk, scheme, digest, rand(width))
        yield signed(1, sk, rand(130), (pss, sha))
        yield signed(2, sk, rand(1024), (padding.PKCS1v15(), sha))
        yield signed(6, sk, rand(111), (padding.PKCS1v15(), hashes.SHA384()))
        yield signed(7, sk, rand(112), (padding.PKCS1v15(), hashes.SHA512()))
    for kind, curve, digest in [(3, ec.SECP256R1(), sha), (4, ec.SECP384R1(), hashes.SHA384()),
                                (5, ec.SECP256R1(), hashes.SHA384()), (9, ec.SECP384R1(), sha)]:
        sk = ec.generate_private_key(curve)
        for length in (0, 130, 146, 1024):
            yield signed(kind, sk, rand(length), (ec.ECDSA(digest),))
        if kind in (3, 4):
            # CertificateVerify binds each key to a curve and digest, unlike X.509.
            scheme, other = (0x0403, 0x0503) if kind == 3 else (0x0503, 0x0403)
            wrong = hashes.SHA384() if kind == 3 else sha
            spki = sk.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            for width in (32, 48):
                transcript = rand(width)
                msg = b" " * 64 + b"TLS 1.3, server CertificateVerify\0" + transcript
                sig = sk.sign(msg, ec.ECDSA(digest))
                cross = sk.sign(msg, ec.ECDSA(wrong))
                yield 8, (spki, transcript, framed(scheme, sig), framed(other, cross),
                          framed(scheme, cross), framed(other, sig))


def check_vectors(tmp, build):
    # Only the public key, message and signatures leave the Python signing process.
    corpus = tmp / "vectors.bin"
    with corpus.open("wb") as out:
        for count, (kind, fields) in enumerate(vectors(), 1):
            out.write(bytes([kind]))
            for field in fields:
                out.write(len(field).to_bytes(2, "big") + field)
    oracle = build("oracle", ORACLE)
    subprocess.run([oracle, corpus], check=True, timeout=60)
    print(f"{count} cryptography vectors and their rejection controls passed", flush=True)


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.PIPE, timeout=20)


def keypair(name, curve=None, subject=None):
    spec = ["ec", "-pkeyopt", f"ec_paramgen_curve:{curve}"] if curve else ["rsa:2048"]
    if curve == "ed25519":
        spec = ["ed25519"]
    openssl("req", "-new", "-nodes", "-newkey", *spec, "-subj", f"/CN={subject or name}",
            "-keyout", name + ".key", "-out", name + ".csr")


def sign(name, issuer, usage, digest, pss=False, zero=False):
    Path("extensions").write_text(usage + "\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    opts = ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"] if pss else []
    if zero:
        opts += ["-set_serial", "0"]
    signer = ["-CA", issuer + ".pem", "-CAkey", issuer + ".key", "-CAcreateserial"] if issuer else [
        "-signkey", name + ".key",
    ]
    openssl("x509", "-req", "-in", name + ".csr", "-days", "2", *(["-" + digest] if digest else []),
            *signer, *opts, "-extfile", "extensions", "-out", name + ".pem")


def certificates():
    ca = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign"
    ee = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
    for name, curve in (("rsa", None), ("p256", "prime256v1"), ("p384", "secp384r1")):
        keypair(name, curve)
        sign(name, None, ca, "sha256")
    keypair("ed", "ed25519")
    sign("ed", None, ca, None)
    keypair("other-ed", "ed25519", "ed")
    sign("other-ed", None, ca, None)
    keypair("ed-leaf", "ed25519")
    sign("ed-leaf", "ed", ee + "subjectAltName=IP:" + IP, None)
    openssl("verify", "-purpose", "sslserver", "-CAfile", "ed.pem", "-verify_ip", IP, "ed-leaf.pem")
    # Older locally distributed trust anchors may have a zero serial. Peer leaves may not.
    keypair("legacy", "prime256v1")
    sign("legacy", None, ca, "sha256", zero=True)
    for name in ("current-leaf", "zero-leaf"):
        keypair(name, "prime256v1")
        sign(name, "legacy", ee + "subjectAltName=IP:" + IP, "sha256", zero=name == "zero-leaf")
    openssl("verify", "-purpose", "sslserver", "-CAfile", "legacy.pem", "-verify_ip", IP, "current-leaf.pem")
    keypair("rsa-leaf")
    sign("rsa-leaf", "rsa", ee + "subjectAltName=DNS:localhost,DNS:service.example.test,IP:" + IP, "sha256", pss=True)
    keypair("ec-leaf", "prime256v1")
    sign("ec-leaf", "p256", ee + "subjectAltName=DNS:localhost", "sha256")
    keypair("cross-curve", "prime256v1")
    sign("cross-curve", "p384", ee + "subjectAltName=IP:" + IP, "sha256")
    openssl("verify", "-purpose", "sslserver", "-CAfile", "p384.pem", "-verify_ip", IP, "cross-curve.pem")
    keypair("p384-leaf", "secp384r1")
    sign("p384-leaf", "p384", ee + "subjectAltName=IP:" + IP, "sha384")
    for digest in ("sha384", "sha512"):
        keypair(digest, "prime256v1")
        sign(digest, "rsa", ee + "subjectAltName=IP:" + IP, digest)
        name = "pss-" + digest
        keypair(name)
        sign(name, "rsa", ee + "subjectAltName=IP:" + IP, digest, pss=True)
        openssl("verify", "-purpose", "sslserver", "-CAfile", "rsa.pem", "-verify_ip", IP, name + ".pem")
    # Include two P-384 issuer signatures and a P-256 leaf signature.
    keypair("upper", "secp384r1")
    sign("upper", "p384", ca, "sha384")
    keypair("lower", "prime256v1")
    issuing = ca.replace("CA:TRUE", "CA:TRUE,pathlen:0")
    sign("lower", "upper", issuing, "sha384")
    keypair("chain", "prime256v1")
    sign("chain", "lower", ee + "subjectAltName=IP:" + IP, "sha256")
    # A second certificate for upper has insufficient path length to issue lower.
    Path("short.csr").symlink_to("upper.csr")
    sign("short", "p384", issuing, "sha384")
    leaf = Path("chain.pem").read_bytes()
    for name, order in [("chain", ("lower", "upper")), ("scrambled", ("upper", "p256", "lower")),
                        ("limited", ("short", "p256", "lower"))]:
        extra = b"".join(Path(part + ".pem").read_bytes() for part in order)
        Path("issuers.pem").write_bytes(extra)
        Path(name + ".pem").write_bytes(leaf + extra)
        if name != "chain":
            Path(name + ".key").symlink_to("chain.key")
        try:
            openssl("verify", "-purpose", "sslserver", "-CAfile", "p384.pem", "-untrusted", "issuers.pem",
                    "-verify_ip", IP, name + ".pem")
        except subprocess.CalledProcessError as err:
            if name != "limited" or b"error 25" not in err.stderr:
                raise
        else:
            if name == "limited":
                raise AssertionError("OpenSSL should reject an excessive intermediate path length")
    Path("indexed").mkdir()
    Path("indexed/root.pem").write_bytes(b"# Local CA\n" + Path("rsa.pem").read_bytes() + b"# End of CA file\n")
    openssl("rehash", "indexed")
    Path("roots").symlink_to("indexed", target_is_directory=True)
    openssl("verify", "-purpose", "sslserver", "-CApath", "indexed", "-verify_ip", IP, "rsa-leaf.pem")
    openssl("verify", "-purpose", "sslserver", "-CAfile", "p256.pem", "-verify_hostname", "localhost", "ec-leaf.pem")


POOLED = r'''
import std/http_tls
import std/os

main() int uses io alloc net:
 use c=http_tls.client(os.argv(1))
 refused=false
 _=c.request("GET","http://localhost/") !badurl: refused=true
 if !refused: return 2
 for i..5:
  ep=os.argv(i+2)
  address=f"{ep}/upload"
  ip=if i==2: "127.0.0.1" else: ""
  use post=c.request("POST",address,"Authorization: Example local","hello",64,5000,ip)?
  if post.status!=201||post.body()!="created": return 3
  invalid=false
  _=c.request("POST",address,"Content-Length: 7","hello",64,5000) !badhttp: invalid=true
  if !invalid||c.idle()!=(if i<4: i+1 else: 4): return 4
 for i..4:
  ep=os.argv(6-i)
  address=f"{ep}?x=1#local"
  ip=if i==2: "127.0.0.1" else: ""
  use get=c.request("GET",address,"X-Check: ok","",64,5000,ip)?
  if get.status!=200||get.body()!="verified"||c.idle()!=3-i: return 5
 // The peer reads the entire POST but closes halfway through the response.
 first=os.argv(2)
 failed=false
 _=c.request("POST",first,"","once",64,5000) !eof|badhttp|net|closed: failed=true
 if !failed||c.idle()!=0: return 6
 0
'''


def pooled(binary, tmp):
    from contextlib import ExitStack
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(tmp / "rsa-leaf.pem", tmp / "rsa-leaf.key")
    with ExitStack() as stack:
        listeners = []
        for _ in range(3):
            listener = stack.enter_context(socket.socket())
            listener.bind((IP, 0))
            listener.listen(2)
            listener.settimeout(7)
            listeners.append(listener)
        # Two hosts on one port, two routes to localhost and two more ports on the same IP.
        listeners.insert(1, listeners[0])
        listeners.insert(1, listeners[0])
        hosts = [IP, "localhost", "localhost", IP, IP]
        urls = [f"https://{h}:{s.getsockname()[1]}" for h, s in zip(hosts, listeners)]

        def accept(listener):
            raw, _ = listener.accept()
            raw.settimeout(7)
            return stack.enter_context(context.wrap_socket(raw, server_side=True))

        child = subprocess.Popen([binary, tmp / "rsa.pem", *urls])
        try:
            peers = []
            for listener in listeners:
                peer = accept(listener)
                one_exchange(peer, b"POST", b"/upload")
                peers.append(peer)
            if peers[0].recv(1):
                raise AssertionError("oldest origin remained active after pool eviction")
            for peer in reversed(peers[1:]):
                one_exchange(peer, b"GET", b"/?x=1")
            peer = accept(listeners[0])
            with peer.makefile("rb") as src:
                if src.readline(512) != b"POST / HTTP/1.1\r\n":
                    raise AssertionError("expected POST on a fresh connection")
                while src.readline(4096) not in (b"", b"\r\n"):
                    pass
                if src.read(4) != b"once":
                    raise AssertionError("missing POST payload")
            peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nx")
            peer.close()
            if child.wait(timeout=8):
                raise AssertionError(f"pool client status {child.returncode}")
            if select.select(listeners, [], [], 0)[0]:
                raise AssertionError("unexpected retry after incomplete POST response")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    print("HTTPS origin isolation, eviction, reuse, response framing and no retry passed", flush=True)


def one_exchange(peer, verb, route, authority=None):
    status, answer = (b"201 Created", b"created") if verb == b"POST" else (b"200 OK", b"verified")
    with peer.makefile("rb") as src:
        if src.readline(512).split() != [verb, route, b"HTTP/1.1"]:
            raise AssertionError("unexpected method or target")
        headers = {}
        while (line := src.readline(4096)) != b"\r\n":
            name, value = line.split(b":", 1)
            headers[name.lower()] = value.strip()
        if authority and headers.get(b"host") != authority:
            raise AssertionError("connection address replaced the HTTP Host field")
        if verb == b"POST":
            if headers.get(b"connection", b"").lower() != b"keep-alive":
                raise AssertionError("missing keep-alive")
            if headers.get(b"authorization") != b"Example local" or headers.get(b"content-length") != b"5":
                raise AssertionError("incorrect POST headers")
            if src.read(5) != b"hello":
                raise AssertionError("incorrect POST body")
            tail = b"Connection: keep-alive\r\n"
        else:
            if b"authorization" in headers or headers.get(b"x-check") != b"ok":
                raise AssertionError("request headers leaked across exchanges")
            tail = b"Connection: close\r\nX-Request: 2\r\n"
        peer.sendall(b"HTTP/1.1 " + status + b"\r\n" + tail + b"Content-Length: "
                     + str(len(answer)).encode() + b"\r\n\r\n" + answer)


def serve(binary, suite, leaf, ca, host, expected):
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(leaf + ".pem", leaf + ".key")
    if expected == "optional":
        context.verify_mode = ssl.CERT_OPTIONAL
    names = []
    context.sni_callback = lambda peer, name, ctx: names.append(name)
    with socket.socket() as listener:
        listener.bind((IP, 0))
        listener.listen(1)
        listener.settimeout(8)
        port = str(listener.getsockname()[1])
        child = subprocess.Popen([binary, host, port, ca, expected])
        try:
            raw, _ = listener.accept()
            with raw:
                raw.settimeout(8)
                try:
                    peer = context.wrap_socket(raw, server_side=True)
                except (ssl.SSLError, ConnectionError):
                    if expected != "reject":
                        raise
                else:
                    with peer:
                        if expected == "reject" or peer.cipher()[0] != suite:
                            raise AssertionError(f"unexpected TLS handshake with {peer.cipher()[0]}")
                        if expected == "optional" and peer.getpeercert(binary_form=True) is not None:
                            raise AssertionError("the client should send an empty certificate list")
                        authority = f"{host}:{port}".encode()
                        one_exchange(peer, b"POST", b"/upload", authority)
                        one_exchange(peer, b"GET", b"/status", authority)
            if names != [None if host == IP else host] or child.wait(timeout=8):
                raise AssertionError(f"unexpected SNI {names!r} or client status {child.returncode}")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    print(suite, leaf, ca, host, expected, "ok")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--target", default="native")
    parser.add_argument("--cryptography", action="store_true", help="also compare fresh AES-GCM, RSA and ECDSA vectors")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tls-http-") as folder:
        tmp = Path(folder)
        paths = {"PATH": os.environ.get("PATH", os.defpath), "QQ_STD": str(ROOT / "std")}

        def build(name, source):
            path = tmp / (name + ".qq")
            path.write_text(source)
            output = tmp / name
            subprocess.run([args.qq.resolve(), "build", "--release", "-t", args.target, "-o", output, path],
                           cwd=ROOT, check=True, env=paths, timeout=90)
            return output

        if args.cryptography:
            check_vectors(tmp, build)
        binary = build("client", CLIENT)
        here = Path.cwd()
        try:
            os.chdir(tmp)
            certificates()
        finally:
            os.chdir(here)
        pooled(build("pooled", POOLED), tmp)
        for suite, leaf, ca, host, result in [
            (AES256, "ed-leaf", "ed.pem", IP, "accept"),
            (AES128, "ed-leaf", "other-ed.pem", IP, "reject"),
            (AES128, "scrambled", "p384.pem", IP, "accept"),
            (AES128, "scrambled", "p256.pem", IP, "reject"),
            (AES128, "limited", "p384.pem", IP, "reject"),
            (AES256, "rsa-leaf", "roots", IP, "accept"),
            (AES256, "cross-curve", "p384.pem", IP, "accept"),
            (AES128, "current-leaf", "legacy.pem", IP, "accept"),
            (AES128, "zero-leaf", "legacy.pem", IP, "reject"),
            (AES128, "ec-leaf", "p256.pem", "localhost", "optional"),
            (AES256, "rsa-leaf", "rsa.pem", IP, "optional"),
            (AES128, "pss-sha384", "rsa.pem", IP, "accept"),
            (AES256, "pss-sha512", "rsa.pem", IP, "accept"),
            (AES128, "p384-leaf", "p384.pem", IP, "accept"),
            (AES256, "p384-leaf", "p384.pem", IP, "accept"),
            (AES128, "sha384", "rsa.pem", IP, "accept"),
            (CHACHA, "sha512", "rsa.pem", IP, "accept"),
            (AES128, "rsa-leaf", "rsa.pem", IP, "accept"),
            (AES256, "rsa-leaf", "indexed", IP, "accept"),
            (AES128, "rsa-leaf", "rsa.pem", "service.example.test", "accept"),
            (AES128, "rsa-leaf", "rsa.pem", "other.example.test", "reject"),
            (CHACHA, "ec-leaf", "p256.pem", "localhost", "accept"),
            (AES256, "chain", "p384.pem", IP, "accept"),
            (AES128, "rsa-leaf", "p256.pem", IP, "reject"),
            (AES256, "ec-leaf", "p256.pem", IP, "reject"),
        ]:
            # Python's ssl module has no portable TLS 1.3 cipher setter. Start a fresh OpenSSL context.
            conf = tmp / "tls.cnf"
            conf.write_text("openssl_conf=app\n[app]\nssl_conf=ssl\n[ssl]\nsystem_default=policy\n"
                            f"[policy]\nCiphersuites={suite}\n")
            if leaf.startswith("pss-"):
                with conf.open("a") as policy:
                    policy.write(f"SignatureAlgorithms=rsa_pss_rsae_{leaf[4:]}\n")
            subprocess.run([sys.executable, "-I", "-B", "-S", Path(__file__).resolve(), "--serve",
                            binary, suite, leaf, ca, host, result], cwd=tmp, timeout=25, check=True,
                           env={"PATH": os.environ.get("PATH", os.defpath), "OPENSSL_CONF": str(conf)})


if __name__ == "__main__":
    if sys.argv[1:2] == ["--serve"]:
        serve(*sys.argv[2:])
    else:
        main()
