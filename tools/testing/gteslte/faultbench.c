/* faultbench FILE: cost of file-backed read faults (one per page) vs MAP_POPULATE (all PTEs in one call, the
 * best case fault-around approaches), plus anonymous zero-fill and private-write (COW) faults for reference. */
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/resource.h>
static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e6+t.tv_nsec/1e3; }
static long minflt(void){ struct rusage r; getrusage(RUSAGE_SELF,&r); return r.ru_minflt; }
int main(int c, char **v){
  int fd=open(v[1],O_RDONLY); struct stat st; fstat(fd,&st); size_t n=st.st_size & ~4095UL, pg=n/4096; volatile char s=0;
  char *buf=malloc(1<<20); while(read(fd,buf,1<<20)>0); /* page cache warm */
  for(int round=0; round<3; round++){
    char *p=mmap(0,n,PROT_READ,MAP_PRIVATE,fd,0); long f0=minflt(); double t0=now();
    for(size_t i=0;i<n;i+=4096) s+=p[i];
    double t1=now(); long f1=minflt(); munmap(p,n);
    p=mmap(0,n,PROT_READ,MAP_PRIVATE|MAP_POPULATE,fd,0); double t2=now(); /* populate cost measured below */
    munmap(p,n); double t3=now(); p=mmap(0,n,PROT_READ,MAP_PRIVATE|MAP_POPULATE,fd,0); double t4=now();
    for(size_t i=0;i<n;i+=4096) s+=p[i]; double t5=now(); munmap(p,n);
    char *a=mmap(0,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); double t6=now();
    for(size_t i=0;i<n;i+=4096) a[i]=1; double t7=now(); munmap(a,n);
    a=mmap(0,n,PROT_READ|PROT_WRITE,MAP_PRIVATE,fd,0); for(size_t i=0;i<n;i+=4096) s+=a[i]; double t8=now();
    for(size_t i=0;i<n;i+=4096) a[i]=1; double t9=now(); munmap(a,n);
    printf("pages=%zu file-read-fault=%.2fus/page (faults=%ld) populate=%.2fus/page(+touch %.2f) anon-zero=%.2fus cow=%.2fus\n",
      pg,(t1-t0)/pg,f1-f0,(t4-t3)/pg,(t5-t4)/pg,(t7-t6)/pg,(t9-t8)/pg);
    (void)t2;
  }
  return s==123;
}
