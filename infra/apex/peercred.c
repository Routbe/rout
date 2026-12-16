// SO_PEERCRED gate: server accepts only expected uid; prints peer pid/uid/gid.
// Usage: peercred <sockpath> <expected_uid>  (one connection, exit 0 accept / 3 deny)
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
int main(int argc,char**argv){
 if(argc!=3) return 2;
 int s=socket(AF_UNIX,SOCK_STREAM,0); struct sockaddr_un a={.sun_family=AF_UNIX};
 strncpy(a.sun_path,argv[1],sizeof(a.sun_path)-1); unlink(argv[1]);
 if(bind(s,(struct sockaddr*)&a,sizeof(a))||listen(s,1)) return 2;
 int c=accept(s,NULL,NULL); struct ucred cr; socklen_t n=sizeof(cr);
 if(getsockopt(c,SOL_SOCKET,SO_PEERCRED,&cr,&n)) return 2;
 printf("pid=%d uid=%d gid=%d\n",cr.pid,cr.uid,cr.gid);
 int ok=(cr.uid==(uid_t)atoi(argv[2]));
 dprintf(c,ok?"OK":"DENY"); close(c); close(s); unlink(argv[1]);
 return ok?0:3;
}
