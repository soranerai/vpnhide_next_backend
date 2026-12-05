#ifndef VPNHIDE_DAEMON_SINGLETON_H
#define VPNHIDE_DAEMON_SINGLETON_H

#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* Abstract Unix sockets are shared across mount namespaces and disappear when
 * the last descriptor closes, including after a crash. */
static inline int daemon_acquire_singleton(void) {
  static const char name[] = "vpnhide.daemon.singleton.v1";
  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

  if (fd < 0)
    return -1;
  memcpy(addr.sun_path + 1, name, sizeof(name) - 1);
  if (bind(fd, (struct sockaddr *)&addr,
           offsetof(struct sockaddr_un, sun_path) + sizeof(name)) < 0) {
    int saved_errno = errno;
    close(fd);
    errno = saved_errno;
    return -1;
  }
  return fd;
}

#endif
