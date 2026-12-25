#include <stdatomic.h>
#include <signal.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#ifdef QQ_SIGNAL_ACCEPT
#include <pthread.h>
#include <poll.h>
#endif
#include <unistd.h>
#endif
#define QQ_HAS_SIGNAL_WAKE 1
#ifndef QQ_SHARED
#define QQ_SHARED static
#endif
QQ_SHARED _Atomic int qq_signal_pending, qq_signal_state;
#ifndef _WIN32
QQ_SHARED _Atomic int qq_signal_active;
#ifdef QQ_SIGNAL_ACCEPT
typedef struct qq_signal_accept_gate_node {
 uint64_t key_a,key_b,key_kind;
 size_t refs;
 pthread_mutex_t gate;
 struct qq_signal_accept_gate_node *next;
} qq_signal_accept_gate_node;
#define QQ_SIGNAL_ACCEPT_BUCKETS 64
#ifdef QQ_SECONDARY
extern pthread_mutex_t qq_signal_accept_map_lock;
#else
QQ_SHARED pthread_mutex_t qq_signal_accept_map_lock=PTHREAD_MUTEX_INITIALIZER;
#endif
QQ_SHARED qq_signal_accept_gate_node *qq_signal_accept_buckets[QQ_SIGNAL_ACCEPT_BUCKETS];
QQ_SHARED qq_signal_accept_gate_node *qq_signal_accept_free_nodes;
static size_t qq_signal_accept_bucket(uint64_t a,uint64_t b,uint64_t kind) {
 uint64_t x=a^(b+0x9e3779b97f4a7c15ULL+(a<<6)+(a>>2))^(kind*0xbf58476d1ce4e5b9ULL);
 x^=x>>30;x*=0xbf58476d1ce4e5b9ULL;x^=x>>27;x*=0x94d049bb133111ebULL;x^=x>>31;
 return (size_t)(x&(QQ_SIGNAL_ACCEPT_BUCKETS-1));
}
static int qq_signal_accept_identity(int fd,uint64_t *a,uint64_t *b) {
 struct stat st;
 if(fstat(fd,&st)!=0)return 0;
 *a=(uint64_t)st.st_dev;*b=(uint64_t)st.st_ino;return 1;
}
static void qq_signal_accept_discard(qq_signal_accept_gate_node *n) {
 if(n){(void)pthread_mutex_destroy(&n->gate);free(n);}
}
static qq_signal_accept_gate_node *qq_signal_accept_new(uint64_t a,uint64_t b,uint64_t kind) {
 qq_signal_accept_gate_node *n=(qq_signal_accept_gate_node*)malloc(sizeof(*n));
 if(!n)return NULL;
 if(pthread_mutex_init(&n->gate,NULL)!=0){free(n);return NULL;}
 n->key_a=a;n->key_b=b;n->key_kind=kind;n->refs=0;n->next=NULL;return n;
}
static int qq_signal_accept_gate_put(qq_signal_accept_gate_node *n) {
 if(pthread_mutex_lock(&qq_signal_accept_map_lock)!=0)return 0;
 if(!n->refs){pthread_mutex_unlock(&qq_signal_accept_map_lock);return 0;}
 n->refs--;
 if(!n->refs) {
  size_t bucket=qq_signal_accept_bucket(n->key_a,n->key_b,n->key_kind);
  qq_signal_accept_gate_node **p=&qq_signal_accept_buckets[bucket];
  while(*p&&*p!=n)p=&(*p)->next;
  if(*p==n){*p=n->next;n->next=qq_signal_accept_free_nodes;qq_signal_accept_free_nodes=n;}
  else {pthread_mutex_unlock(&qq_signal_accept_map_lock);return 0;}
 }
 return pthread_mutex_unlock(&qq_signal_accept_map_lock)==0;
}
static int qq_signal_accept_gate_acquire(int fd,qq_signal_accept_gate_node **out) {
 uint64_t a,b,kind=1;
 if(!qq_signal_accept_identity(fd,&a,&b))return 0;
 qq_signal_accept_gate_node *fresh=NULL;
 size_t bucket=qq_signal_accept_bucket(a,b,kind);
 for(;;) {
  if(pthread_mutex_lock(&qq_signal_accept_map_lock)!=0){qq_signal_accept_discard(fresh);return 0;}
  qq_signal_accept_gate_node *n=qq_signal_accept_buckets[bucket];
  while(n&&(n->key_a!=a||n->key_b!=b||n->key_kind!=kind))n=n->next;
  if(n) {
   if(n->refs==(size_t)-1){pthread_mutex_unlock(&qq_signal_accept_map_lock);qq_signal_accept_discard(fresh);return 0;}
   n->refs++;
   if(pthread_mutex_unlock(&qq_signal_accept_map_lock)!=0){qq_signal_accept_discard(fresh);return 0;}
   qq_signal_accept_discard(fresh);
   if(pthread_mutex_lock(&n->gate)!=0){
    (void)qq_signal_accept_gate_put(n);
    return 0;
   }
   *out=n;return 1;
  }
  if(qq_signal_accept_free_nodes) {
   n=qq_signal_accept_free_nodes;qq_signal_accept_free_nodes=n->next;
   n->key_a=a;n->key_b=b;n->key_kind=kind;n->refs=1;n->next=qq_signal_accept_buckets[bucket];qq_signal_accept_buckets[bucket]=n;
   if(pthread_mutex_unlock(&qq_signal_accept_map_lock)!=0){qq_signal_accept_discard(fresh);return 0;}
   qq_signal_accept_discard(fresh);
   if(pthread_mutex_lock(&n->gate)!=0){
    (void)qq_signal_accept_gate_put(n);
    return 0;
   }
   *out=n;return 1;
  }
  if(fresh) {
   n=fresh;fresh=NULL;n->key_a=a;n->key_b=b;n->key_kind=kind;n->refs=1;n->next=qq_signal_accept_buckets[bucket];qq_signal_accept_buckets[bucket]=n;
   if(pthread_mutex_unlock(&qq_signal_accept_map_lock)!=0)return 0;
   if(pthread_mutex_lock(&n->gate)!=0){
    (void)qq_signal_accept_gate_put(n);
    return 0;
   }
   *out=n;return 1;
  }
  if(pthread_mutex_unlock(&qq_signal_accept_map_lock)!=0)return 0;
  fresh=qq_signal_accept_new(a,b,kind);
  if(!fresh)return 0;
 }
}
static int qq_signal_accept_gate_release(qq_signal_accept_gate_node *n) {
 if(pthread_mutex_unlock(&n->gate)!=0)return 0;
 return qq_signal_accept_gate_put(n);
}
#endif
#endif
#ifdef _WIN32
static BOOL WINAPI qq_signal_console(DWORD event) {
 int sig;
 switch(event) {
  case CTRL_C_EVENT: case CTRL_BREAK_EVENT: sig=SIGINT; break;
  case CTRL_CLOSE_EVENT: case CTRL_LOGOFF_EVENT: case CTRL_SHUTDOWN_EVENT: sig=SIGTERM; break;
  default: return FALSE;
 }
 atomic_store_explicit(&qq_signal_pending,sig,memory_order_relaxed);
 return TRUE;
}
static uint64_t qq_signal_install(void) {
#if ATOMIC_INT_LOCK_FREE != 2
 return 0;
#else
 for (;;) {
  int state=atomic_load_explicit(&qq_signal_state,memory_order_acquire);
  if(state==2)return 1;
  if(state==1)continue;
  int expected=0;
  if(atomic_compare_exchange_weak_explicit(&qq_signal_state,&expected,1,memory_order_acq_rel,memory_order_acquire))break;
 }
 uint64_t ok=SetConsoleCtrlHandler(qq_signal_console,TRUE)?1:0;
 atomic_store_explicit(&qq_signal_state,ok?2:0,memory_order_release);
 return ok;
#endif
}
#ifdef QQ_SIGNAL_WAKE
static inline int qq_signal_wait_fd(void) { return -1; }
#endif
#else
QQ_SHARED _Atomic int qq_signal_rfd1, qq_signal_wfd1;
static void qq_signal_handler(int sig) {
 int saved=errno;
 atomic_fetch_add_explicit(&qq_signal_active,1,memory_order_seq_cst);
 atomic_store_explicit(&qq_signal_pending,sig,memory_order_relaxed);
 if(qq_signal_wfd1){unsigned char b=1;ssize_t n;do{n=write(qq_signal_wfd1-1,&b,1);}while(n<0&&errno==EINTR);}
 atomic_fetch_sub_explicit(&qq_signal_active,1,memory_order_seq_cst);
 errno=saved;
}
static int qq_signal_make_pipe(void) {
 if(qq_signal_rfd1)return 1;
 int fds[2];
 if(pipe(fds)!=0)return 0;
 for(int i=0;i<2;i++){
  int fl=fcntl(fds[i],F_GETFL,0),fdfl=fcntl(fds[i],F_GETFD,0);
  if(fl<0||fdfl<0||fcntl(fds[i],F_SETFL,fl|O_NONBLOCK)<0||fcntl(fds[i],F_SETFD,fdfl|FD_CLOEXEC)<0){close(fds[0]);close(fds[1]);return 0;}
 }
 qq_signal_rfd1=fds[0]+1;qq_signal_wfd1=fds[1]+1;
 return 1;
}
static int qq_signal_wake_pipe(void) {
 if(!qq_signal_wfd1)return 0;
 unsigned char b=1;ssize_t n;
 do{n=write(qq_signal_wfd1-1,&b,1);}while(n<0&&errno==EINTR);
 return n==1||(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK));
}
#ifdef QQ_SIGNAL_WAKE
static int qq_signal_wait_fd(void) {
 return atomic_load_explicit(&qq_signal_state,memory_order_acquire)>=2&&qq_signal_rfd1?qq_signal_rfd1-1:-1;
}
#endif
static void qq_signal_reset_pipe(void) {
 int r=atomic_exchange_explicit(&qq_signal_rfd1,0,memory_order_seq_cst);
 int w=atomic_exchange_explicit(&qq_signal_wfd1,0,memory_order_seq_cst);
 while(atomic_load_explicit(&qq_signal_active,memory_order_seq_cst)) {}
 if(r)close(r-1);
 if(w)close(w-1);
}
static uint64_t qq_signal_install(void) {
#if ATOMIC_INT_LOCK_FREE != 2
 return 0;
#else
 for (;;) {
  int state=atomic_load_explicit(&qq_signal_state,memory_order_acquire);
  if(state==2)return 1;
  if(state==3)return 0;
  if(state==1)continue;
  int expected=0;
  if(atomic_compare_exchange_weak_explicit(&qq_signal_state,&expected,1,memory_order_acq_rel,memory_order_acquire))break;
 }
 if(!qq_signal_make_pipe())goto failed;
 if(atomic_load_explicit(&qq_signal_pending,memory_order_acquire)&&!qq_signal_wake_pipe()){qq_signal_reset_pipe();goto failed;}
 struct sigaction sa={0},old_int,old_term,old_hup;
 sa.sa_handler=qq_signal_handler;
 sigemptyset(&sa.sa_mask);
 sigaddset(&sa.sa_mask,SIGINT);sigaddset(&sa.sa_mask,SIGTERM);sigaddset(&sa.sa_mask,SIGHUP);
 sa.sa_flags=0;
 int installed=0,restore_failed=0;
 if(sigaction(SIGINT,&sa,&old_int)!=0)goto rollback;
 installed=1;
 if(sigaction(SIGTERM,&sa,&old_term)!=0)goto rollback;
 installed=2;
 if(sigaction(SIGHUP,&sa,&old_hup)!=0)goto rollback;
 atomic_store_explicit(&qq_signal_state,2,memory_order_release);
 return 1;
rollback:
 if(installed>=2&&sigaction(SIGTERM,&old_term,NULL)!=0)restore_failed=1;
 if(installed>=1&&sigaction(SIGINT,&old_int,NULL)!=0)restore_failed=1;
 if(restore_failed){atomic_store_explicit(&qq_signal_state,3,memory_order_release);return 0;}
 qq_signal_reset_pipe();
failed:
 atomic_store_explicit(&qq_signal_state,0,memory_order_release);
 return 0;
#endif
}
#endif
#ifdef QQ_SIGNAL_TAKE_USED
static uint64_t qq_signal_take(void) {
 return (uint64_t)atomic_exchange_explicit(&qq_signal_pending,0,memory_order_acq_rel);
}
#endif
