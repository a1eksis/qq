static uint64_t qq_poll(uint64_t fp,uint64_t ep,uint64_t rp,uint64_t n,uint64_t to) {
 if(n>268435456ULL||n>~(size_t)0/sizeof(struct pollfd)-1)return UINT64_MAX;
 int sf=qq_signal_wait_fd();
 uint64_t total=n+(sf>=0);
 if(total>~(size_t)0/sizeof(struct pollfd))return UINT64_MAX;
 void *tmp=NULL;struct pollfd small[32],*pf=total<=32?small:qq_poll_reserve((size_t)total,&tmp);
 if(!pf)return UINT64_MAX;
 for(uint64_t i=0;i<n;i++){
  uint64_t fd,ev;memcpy(&fd,(const uint8_t*)(uintptr_t)fp+i*8,8);memcpy(&ev,(const uint8_t*)(uintptr_t)ep+i*8,8);
  pf[i].fd=qq_poll_fd(fd);pf[i].events=(short)((ev&1?POLLIN:0)|(ev&2?POLLOUT:0));pf[i].revents=0;
 }
 if(sf>=0){pf[n].fd=sf;pf[n].events=POLLIN;pf[n].revents=0;}
 int64_t ts=(int64_t)to;int t=ts<0?-1:(ts>2147483647?2147483647:(int)ts);
 int rc=qq_wait_ms(pf,(nfds_t)total,t,0);
 int sw=sf>=0&&pf[n].revents!=0;
 if(rc>=0)for(uint64_t i=0;i<n;i++){
  short rv=rc?pf[i].revents:0;uint64_t out=(rv&POLLIN?1ULL:0)|(rv&POLLOUT?2ULL:0)|(rv&(POLLERR|POLLNVAL)?4ULL:0)|(rv&POLLHUP?8ULL:0);
  memcpy((uint8_t*)(uintptr_t)rp+i*8,&out,8);
 }
 if(tmp)free(tmp);
 return (uint64_t)(int64_t)(rc>=0?rc-sw:rc);
}
