"""C-level fixtures used by the C11 signal runtime checks."""

ACCEPT_RACE = r'''#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#define QQ_SIGNAL_ACCEPT 1
#define QQ_SIGNAL_TAKE_USED 1
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <time.h>
#include <poll.h>
#include <stdatomic.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
static void qq_nosigpipe(int fd) {(void)fd;}
'''

ACCEPT_RACE_MAIN = r'''
static int listener;
static _Atomic int entered, ready;
static uint64_t accepted[3];
static int takes[3];
static void *wait_accept(void *p) {
 int i=(int)(uintptr_t)p;
 atomic_fetch_add_explicit(&entered,1,memory_order_release);
 accepted[i]=qq_tcp_accept((uint64_t)listener);
 if(accepted[i]==UINT64_MAX)takes[i]=(int)qq_signal_take();
 else atomic_store_explicit(&ready,1,memory_order_release);
 return NULL;
}
static void pause_ms(long ms) {
 struct timespec t={ms/1000,(ms%1000)*1000000L};
 while(nanosleep(&t,&t)<0&&errno==EINTR){}
}
int main(void) {
 if(!qq_signal_install())return 1;
 listener=socket(AF_INET,SOCK_STREAM,0);
 if(listener<0)return 2;
 struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 if(bind(listener,(struct sockaddr*)&a,sizeof(a))||listen(listener,8))return 3;
 socklen_t alen=sizeof(a);if(getsockname(listener,(struct sockaddr*)&a,&alen))return 4;
 pthread_t t[3];
 for(int i=0;i<3;i++)if(pthread_create(&t[i],NULL,wait_accept,(void*)(uintptr_t)i))return 5;
 while(atomic_load_explicit(&entered,memory_order_acquire)!=3)sched_yield();
 pause_ms(50);
 int client=socket(AF_INET,SOCK_STREAM,0);if(client<0||connect(client,(struct sockaddr*)&a,sizeof(a)))return 6;
 for(int i=0;i<1000&&!atomic_load_explicit(&ready,memory_order_acquire);i++)pause_ms(1);
 if(kill(getpid(),SIGTERM))return 7;
 for(int i=0;i<3;i++)pthread_join(t[i],NULL);
 int count=0,signals=0,ok=1;
 for(int i=0;i<3;i++){if(accepted[i]!=UINT64_MAX){count++;close((int)accepted[i]);}else if(takes[i]==SIGTERM)signals++;else if(takes[i]!=0)ok=0;}
 ok=ok&&count==1&&signals==1;
 close(client);close(listener);return ok?0:8;
}
'''

PREINSTALL_ACCEPT_MAIN = r'''
static int listener;
static _Atomic int entered;
static uint64_t accepted[3];
static void *wait_accept(void *raw) {
 int i=(int)(uintptr_t)raw;
 atomic_fetch_add_explicit(&entered,1,memory_order_release);
 accepted[i]=qq_tcp_accept((uint64_t)listener);
 return NULL;
}
int main(void) {
 listener=socket(AF_INET,SOCK_STREAM,0);if(listener<0)return 1;
 struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 if(bind(listener,(struct sockaddr*)&a,sizeof(a))||listen(listener,8))return 2;
 socklen_t n=sizeof(a);if(getsockname(listener,(struct sockaddr*)&a,&n))return 3;
 pthread_t threads[3];for(int i=0;i<3;i++)if(pthread_create(&threads[i],NULL,wait_accept,(void*)(uintptr_t)i))return 4;
 while(atomic_load_explicit(&entered,memory_order_acquire)!=3)sched_yield();
 int clients[3];for(int i=0;i<3;i++){clients[i]=socket(AF_INET,SOCK_STREAM,0);if(clients[i]<0||connect(clients[i],(struct sockaddr*)&a,sizeof(a)))return 5;}
 int ok=1;for(int i=0;i<3;i++){pthread_join(threads[i],NULL);if(accepted[i]==UINT64_MAX)ok=0;else close((int)accepted[i]);close(clients[i]);}
 if(!ok||!qq_signal_install()||qq_signal_take()!=0)return 6;
 close(listener);return 0;
}
'''

ALIAS_ACCEPT_MAIN = r'''
static int listener, alias;
static _Atomic int entered, done[2];
static uint64_t accepted[2];
static void *wait_alias(void *raw) {
 int i=(int)(uintptr_t)raw;
 atomic_fetch_add_explicit(&entered,1,memory_order_release);
 accepted[i]=qq_tcp_accept((uint64_t)(i?alias:listener));
 atomic_store_explicit(&done[i],1,memory_order_release);
 return NULL;
}
static void pause_ms(long ms) {
 struct timespec t={ms/1000,(ms%1000)*1000000L};
 while(nanosleep(&t,&t)<0&&errno==EINTR){}
}
static int connect_client(struct sockaddr_in *a) {
 int fd=socket(AF_INET,SOCK_STREAM,0);
 return fd<0||connect(fd,(struct sockaddr*)a,sizeof(*a))<0?-1:fd;
}
int main(void) {
 if(!qq_signal_install())return 1;
 listener=socket(AF_INET,SOCK_STREAM,0);if(listener<0)return 2;
 struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 if(bind(listener,(struct sockaddr*)&a,sizeof(a))||listen(listener,8))return 3;
 socklen_t n=sizeof(a);if(getsockname(listener,(struct sockaddr*)&a,&n))return 4;
 alias=dup(listener);if(alias<0)return 5;
 accepted[0]=accepted[1]=UINT64_MAX;
 pthread_t t[2];if(pthread_create(&t[0],NULL,wait_alias,(void*)(uintptr_t)0))return 6;
 while(atomic_load_explicit(&entered,memory_order_acquire)!=1)sched_yield();
 pause_ms(100);
 if(pthread_create(&t[1],NULL,wait_alias,(void*)(uintptr_t)1)){kill(getpid(),SIGTERM);pthread_join(t[0],NULL);return 6;}
 while(atomic_load_explicit(&entered,memory_order_acquire)!=2)sched_yield();
 pause_ms(100);
 int early=atomic_load_explicit(&done[0],memory_order_acquire)||atomic_load_explicit(&done[1],memory_order_acquire);
 int c1=connect_client(&a),c2=connect_client(&a);
 if(c1<0||c2<0)kill(getpid(),SIGTERM);
 for(int i=0;i<2;i++)pthread_join(t[i],NULL);
 int ok=!early&&c1>=0&&c2>=0&&accepted[0]!=UINT64_MAX&&accepted[1]!=UINT64_MAX&&qq_signal_take()==0;
 for(int i=0;i<2;i++)if(accepted[i]!=UINT64_MAX)close((int)accepted[i]);
 if(c1>=0)close(c1);
 if(c2>=0)close(c2);
 close(alias);close(listener);
 return ok?0:7;
}
'''

ROLLBACK_MAIN = r'''
static int mode, calls;
int __real_sigaction(int, const struct sigaction *, struct sigaction *);
int __wrap_sigaction(int sig, const struct sigaction *act, struct sigaction *old) {
 ++calls;
 if ((mode==0&&calls==1)||(mode>0&&calls==3)||(mode==2&&calls==4)) {
  if(mode>0&&calls==3)raise(SIGINT);
  errno=EIO; return -1;
 }
 return __real_sigaction(sig,act,old);
}
int main(int argc, char **argv) {
 mode=argc>1?argv[1][0]-'0':0;
 if(qq_signal_install())return 1;
 if(mode==2) {
  if(atomic_load(&qq_signal_state)!=3||qq_signal_wait_fd()<0)return 2;
 } else {
  if(atomic_load(&qq_signal_state)!=0||qq_signal_rfd1||qq_signal_wfd1)return 3;
  if(mode==1&&atomic_load(&qq_signal_pending)!=SIGINT)return 4;
  if(!qq_signal_install())return 5;
  if(mode==1) {
   struct pollfd q={qq_signal_wait_fd(),POLLIN,0};
   if(q.fd<0||poll(&q,1,0)!=1||!(q.revents&POLLIN)||qq_signal_take()!=SIGINT)return 6;
  }
 }
 if(raise(SIGTERM))return 7;
 struct pollfd p={qq_signal_wait_fd(),POLLIN,0};
 if(p.fd<0||poll(&p,1,1000)!=1||!(p.revents&POLLIN))return 8;
 if(qq_signal_take()!=SIGTERM)return 9;
 if(mode==2&&qq_signal_install())return 10;
 return 0;
}
'''

POLL_WAKE_MAIN = r'''
static _Atomic int started;
static int wait_results[2];
static int take_results[2];
static void *wait_signal(void *raw) {
 int id=(int)(uintptr_t)raw;
 uint64_t fds[32],events[32]={0},ready[32]={0};
 for(int i=0;i<32;i++)fds[i]=UINT64_MAX;
 atomic_fetch_add_explicit(&started,1,memory_order_release);
 wait_results[id]=(int)qq_poll((uint64_t)(uintptr_t)fds,(uint64_t)(uintptr_t)events,
                               (uint64_t)(uintptr_t)ready,32,UINT64_MAX);
 take_results[id]=(int)qq_signal_take();
 return NULL;
}
int main(void) {
 if(!qq_signal_install())return 1;
 pthread_t threads[2];
 if(pthread_create(&threads[0],NULL,wait_signal,(void*)(uintptr_t)0)||
    pthread_create(&threads[1],NULL,wait_signal,(void*)(uintptr_t)1))return 2;
 while(atomic_load_explicit(&started,memory_order_acquire)!=2)sched_yield();
 struct timespec delay={0,50000000};nanosleep(&delay,NULL);
 if(raise(SIGTERM))return 3;
 pthread_join(threads[0],NULL);pthread_join(threads[1],NULL);
 if(wait_results[0]!=0||wait_results[1]!=0||
    ((take_results[0]==SIGTERM)+(take_results[1]==SIGTERM))!=1)return 4;
 if(qq_poll(0,0,0,0,-1)!=0)return 5;
 int fds[2];if(pipe(fds))return 6;char byte='x';if(write(fds[1],&byte,1)!=1)return 7;
 uint64_t fd=(uint64_t)fds[0],events=1,ready=0;
 if(raise(SIGINT))return 8;
 int rc=(int)qq_poll((uint64_t)(uintptr_t)&fd,(uint64_t)(uintptr_t)&events,
                     (uint64_t)(uintptr_t)&ready,1,1000);
 if(rc!=1||ready!=1||qq_signal_take()!=SIGINT)return 9;
 close(fds[0]);close(fds[1]);return 0;
}
'''


ACTIVE_ROLLBACK_MAIN = r'''
static pthread_t target_thread;
static pthread_mutex_t target_mu=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t target_cv=PTHREAD_COND_INITIALIZER;
static _Atomic int target_ready,target_done,hold_write,write_entered,allow_write,write_ok;
ssize_t __real_write(int,const void*,size_t);
ssize_t __wrap_write(int fd,const void *buf,size_t len) {
 if(atomic_load_explicit(&hold_write,memory_order_acquire)) {
  atomic_store_explicit(&write_entered,1,memory_order_release);
  while(!atomic_load_explicit(&allow_write,memory_order_acquire))sched_yield();
  atomic_store_explicit(&hold_write,0,memory_order_release);
 }
 ssize_t n=__real_write(fd,buf,len);
 if(n==(ssize_t)len)atomic_store_explicit(&write_ok,1,memory_order_release);
 return n;
}
int __real_sigaction(int,const struct sigaction*,struct sigaction*);
int __wrap_sigaction(int sig,const struct sigaction *act,struct sigaction *old) {
 if(sig==SIGTERM&&act&&atomic_load_explicit(&qq_signal_state,memory_order_acquire)==1){
  if(pthread_kill(target_thread,SIGINT))return -1;
  while(!atomic_load_explicit(&write_entered,memory_order_acquire))sched_yield();
  errno=EIO;return -1;
 }
 return __real_sigaction(sig,act,old);
}
static void *target_main(void *unused) {
 (void)unused;atomic_store_explicit(&target_ready,1,memory_order_release);
 pthread_mutex_lock(&target_mu);
 while(!atomic_load_explicit(&target_done,memory_order_acquire))pthread_cond_wait(&target_cv,&target_mu);
 pthread_mutex_unlock(&target_mu);return NULL;
}
static void *install_main(void *unused) {(void)unused;return (void*)(uintptr_t)qq_signal_install();}
int main(void) {
 pthread_t installer;void *result=NULL;
 if(pthread_create(&target_thread,NULL,target_main,NULL))return 1;
 while(!atomic_load_explicit(&target_ready,memory_order_acquire))sched_yield();
 atomic_store(&hold_write,1);
 if(pthread_create(&installer,NULL,install_main,NULL))return 2;
 for(int i=0;i<5000;i++) {
  if(atomic_load_explicit(&write_entered,memory_order_acquire)&&!qq_signal_rfd1&&!qq_signal_wfd1)break;
  struct timespec t={0,1000000};nanosleep(&t,NULL);
 }
 if(!atomic_load(&write_entered)||qq_signal_rfd1||qq_signal_wfd1)return 3;
 atomic_store_explicit(&allow_write,1,memory_order_release);
 pthread_join(installer,&result);
 if(result||atomic_load(&qq_signal_state)!=0||!atomic_load(&write_ok))return 4;
 if(qq_signal_take()!=SIGINT)return 5;
 pthread_mutex_lock(&target_mu);atomic_store(&target_done,1);pthread_cond_signal(&target_cv);pthread_mutex_unlock(&target_mu);
 pthread_join(target_thread,NULL);return 0;
}
'''
