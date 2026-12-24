/* syscallbench [audit 0|1]: optionally set the kernel audit "enabled" flag (netlink AUDIT_SET, needs root),
 * then fork a child (audit context is decided at fork) that times 2M getppid() calls. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <linux/netlink.h>
#include <linux/audit.h>
static int audit_set(int en){
  int s=socket(AF_NETLINK,SOCK_RAW,NETLINK_AUDIT); if(s<0){perror("socket");return -1;}
  struct { struct nlmsghdr h; struct audit_status st; } m; memset(&m,0,sizeof m);
  m.h.nlmsg_len=sizeof m; m.h.nlmsg_type=AUDIT_SET; m.h.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK;
  m.st.mask=AUDIT_STATUS_ENABLED; m.st.enabled=en;
  struct sockaddr_nl a={.nl_family=AF_NETLINK}; int r=sendto(s,&m,sizeof m,0,(struct sockaddr*)&a,sizeof a); close(s); return r;
}
int main(int c,char**v){
  if(c>2 && !strcmp(v[1],"audit")) printf("audit_set(%s)=%d\n",v[2],audit_set(atoi(v[2])));
  pid_t p=fork(); if(p==0){ struct timespec a,b; for(int r=0;r<3;r++){ clock_gettime(CLOCK_MONOTONIC,&a);
      for(int i=0;i<2000000;i++) getppid(); clock_gettime(CLOCK_MONOTONIC,&b);
      printf("  getppid: %.1f ns/call\n",((b.tv_sec-a.tv_sec)*1e9+(b.tv_nsec-a.tv_nsec))/2e6);} fflush(stdout); _exit(0);}
  waitpid(p,0,0); return 0;
}
