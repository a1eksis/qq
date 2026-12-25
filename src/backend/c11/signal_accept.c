static uint64_t qq_tcp_accept(uint64_t fd) {
 if(fd>INT32_MAX)return UINT64_MAX;
#ifdef _WIN32
 int c;do{c=accept((int)fd,NULL,NULL);}while(c<0&&errno==EINTR);
 if(c>=0){qq_nosigpipe(c);}
 return (uint64_t)(int64_t)c;
#else
 qq_signal_accept_gate_node *gate=NULL;
 int sf=qq_signal_wait_fd(),listen_flags=0,changed=0,c=-1;
 struct pollfd p[2]={{(int)fd,POLLIN,0},{sf,POLLIN,0}};
 if(!qq_signal_accept_gate_acquire((int)fd,&gate))return UINT64_MAX;
 listen_flags=fcntl((int)fd,F_GETFL,0);
 if(listen_flags<0)goto done;
 if(listen_flags&O_NONBLOCK){
#if defined(__linux__) || defined(__FreeBSD__)
  do{c=accept4((int)fd,NULL,NULL,SOCK_CLOEXEC);}while(c<0&&errno==EINTR);
#else
  do{c=accept((int)fd,NULL,NULL);}while(c<0&&errno==EINTR);
  if(c>=0&&fcntl(c,F_SETFD,FD_CLOEXEC)!=0){close(c);c=-1;}
#endif
  goto done;
 }
 if(!(listen_flags&O_NONBLOCK)){
  if(fcntl((int)fd,F_SETFL,listen_flags|O_NONBLOCK)<0)goto done;
  changed=1;
 }
 for(;;){
  if(atomic_load_explicit(&qq_signal_pending,memory_order_relaxed))break;
  int rc=poll(p,sf>=0?2:1,-1);
  if(rc<0){if(errno==EINTR)continue;break;}
  if(sf>=0&&p[1].revents)break;
  if(!p[0].revents)continue;
#if defined(__linux__) || defined(__FreeBSD__)
  c=accept4((int)fd,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
#else
  c=accept((int)fd,NULL,NULL);
  if(c>=0&&fcntl(c,F_SETFD,FD_CLOEXEC)!=0){close(c);c=-1;break;}
#endif
  if(c>=0){
   int flags=fcntl(c,F_GETFL,0);
   if(flags<0||fcntl(c,F_SETFL,flags&~O_NONBLOCK)<0){close(c);c=-1;break;}
   break;
  }
  if(errno!=EINTR&&errno!=EAGAIN&&errno!=EWOULDBLOCK)break;
 }
done:
 if(changed&&fcntl((int)fd,F_SETFL,listen_flags)<0){if(c>=0)close(c);c=-1;}
 if(!qq_signal_accept_gate_release(gate)){if(c>=0)close(c);return UINT64_MAX;}
 if(c>=0)qq_nosigpipe(c);
 return (uint64_t)(int64_t)c;
#endif
}
