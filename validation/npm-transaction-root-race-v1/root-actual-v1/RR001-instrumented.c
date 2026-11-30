#define _GNU_SOURCE 1
#define _DARWIN_C_SOURCE 1
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#if defined(__linux__)
#include <sys/syscall.h>
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif
#endif
/* Trusted controller primitive, never archive/package code. Parent directories
 * are opened component-by-component without following links. This prevents
 * path aliases, not a malicious owner moving already-open directories. */
static int valid_name(const char *name) {
  if (!name || !*name || !strcmp(name,".") || !strcmp(name,"..")) return 0;
  for (const unsigned char *p=(const unsigned char *)name;*p;p++)
    if (*p=='/' || *p=='\\' || *p<32 || *p==127) return 0;
  return 1;
}
static int open_directory(const char *value) {
  if (!value || value[0]!='/') { errno=EINVAL; return -1; }
  int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
  if (fd<0) return -1;
  char *copy=strdup(value); if (!copy) { close(fd); errno=ENOMEM; return -1; }
  char *save=NULL;
  for (char *part=strtok_r(copy,"/",&save);part;part=strtok_r(NULL,"/",&save)) {
    if (!valid_name(part)) { free(copy);close(fd);errno=EINVAL;return -1; }
    struct stat s;
    if (fstatat(fd,part,&s,AT_SYMLINK_NOFOLLOW)<0) { int e=errno;free(copy);close(fd);errno=e;return -1; }
    if (S_ISLNK(s.st_mode)) { free(copy);close(fd);errno=ELOOP;return -1; }
    if (!S_ISDIR(s.st_mode)) { free(copy);close(fd);errno=ENOTDIR;return -1; }
    int next=openat(fd,part,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (next<0) { int e=errno;free(copy);close(fd);errno=e;return -1; }
    close(fd);fd=next;
  }
  free(copy);return fd;
}
static int number(const char *s,uintmax_t *out) {
  if (!s || !*s) return 0;
  for (const unsigned char *p=(const unsigned char *)s;*p;p++) if (*p<'0'||*p>'9') return 0;
  char *end=NULL;errno=0;*out=strtoumax(s,&end,10);return !errno && end && !*end;
}
static int reject(int e) { fprintf(stderr,"ERRNO=%d\n",e);return 1; }
int main(int argc,char **argv) {
  if (argc!=7 || !valid_name(argv[2]) || !valid_name(argv[4])) return reject(EINVAL);
  uintmax_t expected_dev,expected_ino;
  if (!number(argv[5],&expected_dev)||!number(argv[6],&expected_ino)) return reject(EINVAL);
  int source=open_directory(argv[1]);if(source<0)return reject(errno);
  int target=open_directory(argv[3]);if(target<0){int e=errno;close(source);return reject(e);}
  struct stat before,existing,after;
  if(fstatat(source,argv[2],&before,AT_SYMLINK_NOFOLLOW)<0){int e=errno;close(source);close(target);return reject(e);}
  if(S_ISLNK(before.st_mode)){close(source);close(target);return reject(ELOOP);}
  if(!S_ISREG(before.st_mode)&&!S_ISDIR(before.st_mode)){close(source);close(target);return reject(EINVAL);}
  if(S_ISREG(before.st_mode)&&before.st_nlink!=1){close(source);close(target);return reject(EMLINK);}
  if((uintmax_t)before.st_dev!=expected_dev||(uintmax_t)before.st_ino!=expected_ino){close(source);close(target);return reject(ESTALE);}
  if(fstatat(target,argv[4],&existing,AT_SYMLINK_NOFOLLOW)==0){close(source);close(target);return reject(EEXIST);}
  if(errno!=ENOENT){int e=errno;close(source);close(target);return reject(e);}
  if(write(STDOUT_FILENO,"READY\n",6)!=6)return reject(EIO);
  char release; if(read(STDIN_FILENO,&release,1)!=1)return reject(EIO);
  int result;
#if defined(__linux__) && defined(SYS_renameat2)
  result=(int)syscall(SYS_renameat2,source,argv[2],target,argv[4],RENAME_NOREPLACE);
#elif defined(__APPLE__)
  result=renameatx_np(source,argv[2],target,argv[4],RENAME_EXCL);
#else
  errno=ENOSYS;result=-1;
#endif
  if(result<0){int e=errno;close(source);close(target);return reject(e);}
  if(fstatat(target,argv[4],&after,AT_SYMLINK_NOFOLLOW)<0||after.st_dev!=before.st_dev||after.st_ino!=before.st_ino){close(source);close(target);return reject(ESTALE);}
  close(source);close(target);
  printf("{\"ok\":true,\"device\":\"%" PRIuMAX "\",\"inode\":\"%" PRIuMAX "\"}\n",(uintmax_t)after.st_dev,(uintmax_t)after.st_ino);
  return 0;
}
