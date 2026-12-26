#!/usr/bin/env python3
"""Exercise outbound TCP over loopback in both C11 runtimes and interpreters."""

import argparse
import errno
import ipaddress
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = """import std/net
dial(h str,p uint,mode str) net.TcpStream!net uses net:
 if mode=="first": return net.connect_for_write(h,p)?
 if mode=="blocking": return net.connect(h,p)?
 net.connect_timeout(h,p,1000,mode=="timed-first")?
main() int uses net io:
 p=str.parse_u64(arg(2)) !badint: return 41
 c=dial(arg(1),p,arg(3)) !net: return 42
 n=c.write_str_timeout("Q",1000) !net: return 43
 if n!=1: return 44
 reply byte[1]=[0]
 c.read_exact_timeout(reply[..],1000) !_: return 45
 port=tcp_local_port(c.fd)
 c.close()
 if reply[0]!='R'||port<=0: return 46
 print_u(port as uint)
 0
"""
CONNECT_PROBE = """main() int uses net:
 fd=tcp_connect("",1,false,1000)
 if fd>=0: return 1
 if tcp_local_port(fd)>=0: return 2
 0
"""
MODES = ("blocking", "timed", "first", "timed-first")
WRAPPED_CALLS = ("getaddrinfo", "freeaddrinfo", "clock_gettime", "connect", "close", "poll",
                 "getsockopt", "getsockname")
C_CHECK = r'''
#define main qq_generated_main
#include "connect_probe.c"
#undef main
#include <assert.h>

#ifdef QQ_WRAP_SOCKET_CALLS
enum { LIVE, DEADLINE, READY, EMPTY };
static int fake, connections, closed, polls, freed, socket_errors;
static short readiness;
static uint64_t now_ms=1000;
static struct sockaddr_in candidates[2];
static struct sockaddr_in6 v6;
static struct addrinfo answers[3];
int __real_getaddrinfo(const char*,const char*,const struct addrinfo*,struct addrinfo**);
void __real_freeaddrinfo(struct addrinfo*);
int __real_clock_gettime(clockid_t,struct timespec*);
int __real_connect(int,const struct sockaddr*,socklen_t);
int __real_close(int);
int __real_poll(struct pollfd*,nfds_t,int);
int __real_getsockopt(int,int,int,void*,socklen_t*);
int __real_getsockname(int,struct sockaddr*,socklen_t*);

int __wrap_getaddrinfo(const char *host,const char *port,const struct addrinfo *hint,struct addrinfo **out){
 if(!fake)return __real_getaddrinfo(host,port,hint,out);
 assert(fake==DEADLINE);
 assert(!strcmp(host,"localhost")&&!strcmp(port,"54321"));
 assert(hint->ai_family==AF_UNSPEC&&hint->ai_socktype==SOCK_STREAM);
 v6=(struct sockaddr_in6){.sin6_family=AF_INET6,.sin6_port=htons(54321),.sin6_addr=IN6ADDR_LOOPBACK_INIT};
 answers[0]=(struct addrinfo){.ai_family=AF_INET6,.ai_addrlen=sizeof(v6),
  .ai_addr=(struct sockaddr*)&v6,.ai_next=&answers[1]};
 for(int i=0;i<2;i++){
  candidates[i].sin_family=AF_INET;
  candidates[i].sin_port=htons(54321);
  candidates[i].sin_addr.s_addr=htonl(INADDR_LOOPBACK+i);
  answers[i+1]=(struct addrinfo){.ai_family=AF_INET,.ai_addrlen=sizeof(candidates[i]),
   .ai_addr=(struct sockaddr*)&candidates[i],.ai_next=i==0?&answers[2]:NULL};
 }
 *out=answers;
 now_ms+=200;
 return 0;
}
void __wrap_freeaddrinfo(struct addrinfo *it){
 if(!fake){__real_freeaddrinfo(it);return;}
 assert(it==answers);
 freed++;
}
int __wrap_clock_gettime(clockid_t id,struct timespec *out){
 if(!fake || id!=CLOCK_MONOTONIC)return __real_clock_gettime(id,out);
 *out=(struct timespec){(time_t)(now_ms/1000),(long)(now_ms%1000)*1000000};
 return 0;
}
int __wrap_connect(int fd,const struct sockaddr *sa,socklen_t len){
 if(!fake)return __real_connect(fd,sa,len);
 assert(connections==closed&&connections<2);
 assert(len==sizeof(struct sockaddr_in)&&sa->sa_family==AF_INET);
 const struct sockaddr_in *v4=(const struct sockaddr_in*)sa;
 assert(fake==DEADLINE||fake==READY);
 assert(v4->sin_addr.s_addr==(fake==DEADLINE?candidates[connections].sin_addr.s_addr:htonl(INADDR_LOOPBACK)));
 assert(v4->sin_port==htons(54321));
 int flags=fcntl(fd,F_GETFL,0);
 assert(flags>=0&&(flags&O_NONBLOCK));
 assert(fcntl(fd,F_GETFD,0)==FD_CLOEXEC);
 connections++;
 errno=EINPROGRESS;
 return -1;
}
int __wrap_close(int fd){
 if(fake){assert(closed+1==connections);closed++;}
 return __real_close(fd);
}
int __wrap_poll(struct pollfd *p,nfds_t n,int ms){
 if(!fake)return __real_poll(p,n,ms);
 assert(n==1&&p->events==POLLOUT);
 if(fake==READY){
  assert(ms==50&&polls++==0);
  p->revents=readiness;
  return 1;
 }
 assert(fake==DEADLINE);
 switch(polls++){
 case 0: assert(ms==50);now_ms+=20;errno=EINTR;return -1;
 case 1: assert(ms==30);now_ms+=10;p->revents=POLLERR;return 1;
 case 2: assert(ms==20);now_ms+=20;return 0;
 default: abort();
 }
}
int __wrap_getsockopt(int fd,int level,int name,void *out,socklen_t *len){
 if(!fake)return __real_getsockopt(fd,level,name,out,len);
 assert(level==SOL_SOCKET&&name==SO_ERROR&&*len==sizeof(int));
 assert((fake==DEADLINE&&polls==2)||(fake==READY&&polls==1));
 socket_errors++;
 *(int*)out=ECONNREFUSED;
 return 0;
}
int __wrap_getsockname(int fd,struct sockaddr *addr,socklen_t *len){
 assert(*len>=sizeof(struct sockaddr_storage));
 return __real_getsockname(fd,addr,len);
}
#endif

int main(int argc,char **argv){
#ifdef QQ_WRAP_SOCKET_CALLS
 if(argc==2&&!strcmp(argv[1],"deadline")){
  fake=DEADLINE;
  int64_t fd=(int64_t)qq_tcp_conn((uint64_t)(uintptr_t)"localhost",9,54321,0,50);
  assert(fd<0&&connections==2&&closed==2&&polls==3&&freed==1&&socket_errors==1);
  return 0;
 }
 if(argc==2&&!strcmp(argv[1],"readiness")){
  const struct {short revents; int errors;} cases[]={
   {POLLOUT,1},{POLLERR,1},{POLLHUP,1},{POLLNVAL,0},{POLLIN,0}
  };
  fake=READY;
  for(size_t i=0;i<sizeof(cases)/sizeof(*cases);i++){
   readiness=cases[i].revents;
   connections=closed=polls=socket_errors=0;
   int64_t fd=(int64_t)qq_tcp_conn((uint64_t)(uintptr_t)"127.0.0.1",9,54321,0,50);
   assert(fd<0&&connections==1&&closed==1&&polls==1&&socket_errors==cases[i].errors);
  }
  return 0;
 }
 if(argc==2&&!strcmp(argv[1],"empty")){
  fake=EMPTY;
  assert((int64_t)qq_tcp_conn((uint64_t)(uintptr_t)"",0,54321,0,50)<0);
  return 0;
 }
#endif
 assert(argc==3);
 const char *host=argv[1];
 int fd=(int)qq_tcp_conn((uint64_t)(uintptr_t)host,strlen(host),strtoul(argv[2],NULL,10),0,1000);
 assert(fd>=0);
 assert(fcntl(fd,F_GETFD,0)==FD_CLOEXEC);
 int flags=fcntl(fd,F_GETFL,0);
 assert(flags>=0&&!(flags&O_NONBLOCK));
 int nagle=0;
 socklen_t n=sizeof(nagle);
 assert(getsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&nagle,&n)==0&&nagle==1);
 assert((int64_t)qq_tcp_port(fd)>0);
 return close(fd)!=0;
}
'''


def run(command, *, check=True):
    result = subprocess.run(command, cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                            capture_output=True, timeout=60)
    if check:
        assert result.returncode == 0, (result.args, result.returncode, result.stdout, result.stderr)
    return result


def bind_loopback(family, port=0, *, listen=False):
    sock = socket.socket(family)
    try:
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        address = "::1" if family == socket.AF_INET6 else "127.0.0.1"
        sock.bind((address, port))
        if listen:
            sock.listen(1)
        return sock
    except BaseException:
        sock.close()
        raise


def ipv6_available():
    try:
        with bind_loopback(socket.AF_INET6):
            return True
    except OSError as exc:
        if exc.errno not in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EADDRNOTAVAIL):
            raise
        print(f"SKIP IPv6 loopback is unavailable ({exc})")
        return False


def exchange(command, listener, host, mode):
    args = [*command, host, str(listener.getsockname()[1]), mode]
    listener.settimeout(5)
    with subprocess.Popen(args, cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            try:
                peer, remote = listener.accept()
            except TimeoutError:
                out, err = child.communicate(timeout=5)
                raise AssertionError((args, "no connection", child.returncode, out, err)) from None
            with peer:
                peer.settimeout(5)
                assert peer.recv(1) == b"Q", args
                peer.sendall(b"R")
            out, err = child.communicate(timeout=5)
            assert (child.returncode, out, err) == (0, f"{remote[1]}\n".encode(), b""), (args, out, err)
        finally:
            if child.poll() is None:
                child.kill()


def local_dual_stack_name():
    answers = socket.getaddrinfo("localhost", 0, socket.AF_UNSPEC, socket.SOCK_STREAM)
    return ({entry[0] for entry in answers} == {socket.AF_INET, socket.AF_INET6}
            and all(ipaddress.ip_address(entry[4][0]).is_loopback for entry in answers))


def test_client(command, have_ipv6, have_dual_stack_name):
    families = [(socket.AF_INET, "127.0.0.1")]
    if have_ipv6:
        families.append((socket.AF_INET6, "::1"))
    for family, host in families:
        for mode in MODES:
            with bind_loopback(family, listen=True) as listener:
                exchange(command, listener, host, mode)
        with bind_loopback(family) as refused:
            result = run([*command, host, str(refused.getsockname()[1]), "timed"], check=False)
            assert (result.returncode, result.stdout, result.stderr) == (42, b"", b""), result
    if have_dual_stack_name:
        # Resolution order varies. The only listening candidate is IPv6.
        attempts = 8
        for attempt in range(attempts):
            with bind_loopback(socket.AF_INET6, listen=True) as listener:
                # The IPv6 ephemeral port can already be in use on IPv4.
                try:
                    refusal = bind_loopback(socket.AF_INET, listener.getsockname()[1])
                except OSError as exc:
                    if exc.errno != errno.EADDRINUSE or attempt + 1 == attempts:
                        raise
                    continue
                with refusal:
                    exchange(command, listener, "localhost", "timed")
                break
    print(f"PASS {command[0]} {command[1] if len(command) > 1 else 'generated C11'} TCP loopback", flush=True)


def test_c11_hooks(compiler, cc, directory, have_ipv6):
    src = directory / "connect_probe.qq"
    generated = src.with_suffix(".c")
    check_source = directory / "hooks.c"
    probe = directory / "hooks"
    src.write_text(CONNECT_PROBE, encoding="utf-8")
    check_source.write_text(C_CHECK, encoding="utf-8")
    run([compiler, "run", "-t", "interp", src, "--"])
    run([compiler, "build", "-t", "c11", "--release", "-o", generated, src])
    flags = []
    if sys.platform.startswith("linux"):
        flags = ["-DQQ_WRAP_SOCKET_CALLS", *(f"-Wl,--wrap={name}" for name in WRAPPED_CALLS)]
    run([cc, "-std=c11", "-O2", "-Werror=implicit-function-declaration", *flags, check_source, "-o", probe])
    families = [(socket.AF_INET, "127.0.0.1")]
    if have_ipv6:
        families.append((socket.AF_INET6, "::1"))
    for family, host in families:
        with bind_loopback(family, listen=True) as listener:
            run([probe, host, str(listener.getsockname()[1])])
    if flags:
        for mode in ("empty", "readiness", "deadline"):
            run([probe, mode])
    print(f"PASS {compiler} C11 descriptor flags and port lookup"
          + (" plus empty host, readiness and deadline under EINTR" if flags else ""), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--require-ipv6", action="store_true",
                        help="fail when IPv6 loopback is unavailable")
    args = parser.parse_args()
    have_ipv6 = ipv6_available()
    if args.require_ipv6 and not have_ipv6:
        parser.error("IPv6 loopback is required")
    have_dual_stack_name = have_ipv6 and local_dual_stack_name()
    if have_ipv6 and not have_dual_stack_name:
        print("SKIP localhost fallback fixture without both loopback families")
    with tempfile.TemporaryDirectory(prefix="qq_tcp_connect_") as temporary:
        directory = Path(temporary)
        src = directory / "client.qq"
        src.write_text(PROGRAM, encoding="utf-8")
        for kind, compiler in (("stage0", args.qqc.resolve()), ("selfhost", args.qq.resolve())):
            generated = directory / f"{kind}.c"
            native = generated.with_suffix("")
            run([compiler, "build", "-t", "c11", "--release", "-o", generated, src])
            run([args.cc, "-std=c11", "-O2", generated, "-o", native])
            test_client([native], have_ipv6, have_dual_stack_name)
            test_client([compiler, "run", "-t", "interp", src, "--"], have_ipv6, have_dual_stack_name)
            test_c11_hooks(compiler, args.cc, directory, have_ipv6)


if __name__ == "__main__":
    main()
