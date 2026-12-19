"""Offline wire framing using opaque fixture bytes, without a TLS provider."""
from . import ALL_RT_INTERP_PROFILES, Case


CASES = [
    Case(
        "tls_client_hello_wire", "arith", "run", "pass",
        r"""import std/tls
import std/str
hello(c *tls.TlsConfig,share bytes,head str,grp half) uses alloc panic:
 rnd byte[32]; sid bytes
 use w=tls.encode_client_hello(c,rnd[..],sid,share) !_: trap()
 s=w.as_str()
 i=str.find(s,head) else trap()
 off=i+head.len
 assert(s[off..off+share.len]==share as str)
 use h=tls.parse_client_hello(s) !_: trap()
 assert(h.sni=="example.com"&&h.alpn.len==2&&h.alpn[0]=="h2"&&h.alpn[1]=="http/1.1")
 assert(h.groups[0]==grp&&h.key_share_groups.len==1&&h.key_share_groups[0]==grp)
main() uses alloc panic:
 use c=tls.default_config("example.com")
 data byte[1216]; data[0]=0xa5; data[31]=0x42; data[1215]=0x5a
 // Extension ID, extension length, list length, group ID, opaque share length.
 hello(&c,data[..32],"\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20",29)
 gs half[1]=[tls.GRP_X25519MLKEM768]
 c.set_groups(gs[..]); c.set_key_shares(gs[..])
 hello(&c,data[..],"\x00\x33\x04\xc6\x04\xc4\x11\xec\x04\xc0",4588)
""",
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
]
