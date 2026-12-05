#include <assert.h>
#include "../../daemon/daemon.h"

static int rule, adds, dels, fail_del, present = 1;
static ino_t fake_inode = 10;
static const char *target = "/sys/class/net/test0";

static int mock_access(const char *path, int mode) {
  (void)mode;
  return strcmp(path, "/proc/susfs_path") ? -1 : 0;
}

static int mock_stat(const char *path, struct stat *st) {
  memset(st, 0, sizeof(*st));
  if (!present || strcmp(path, target)) {
    errno = ENOENT;
    return -1;
  }
  st->st_dev = 1;
  st->st_ino = fake_inode;
  return 0;
}

static char *mock_realpath(const char *path, char *out) {
  (void)path;
  (void)out;
  return NULL;
}

static int mock_open(const char *path, int flags, ...) {
  (void)path;
  (void)flags;
  return 999;
}

static int mock_close(int fd) {
  (void)fd;
  return 0;
}

static ssize_t mock_write(int fd, const void *buf, size_t n) {
  (void)fd;
  if (!strncmp(buf, "del ", 4)) {
    dels++;
    if (fail_del) {
      errno = EIO;
      return -1;
    }
    rule = 0;
  } else if (!strncmp(buf, "add ", 4)) {
    adds++;
    rule++;
  } else {
    assert(0);
  }
  return n;
}

unsigned long long daemon_get_time_ms(void) { return 100000; }

#define access mock_access
#define stat(...) mock_stat(__VA_ARGS__)
#define realpath mock_realpath
#define open mock_open
#define close mock_close
#define write mock_write
#include "../../daemon/file_hiding.c"
#undef stat

int main(void) {
  struct vpnhide_vpn_ifindexes vpns = {0};
  vpns.count = 1;
  strcpy(vpns.vpns[0].name, "test0");

  file_hiding_sync_interfaces(&vpns);
  assert(adds == 1 && dels == 1 && rule == 1);
  file_hiding_sync_interfaces(&vpns);
  assert(adds == 1 && dels == 1);
  fake_inode++;
  file_hiding_sync_interfaces(&vpns);
  assert(adds == 2 && dels == 2 && rule == 1);
  fake_inode++;
  fail_del = 1;
  file_hiding_sync_interfaces(&vpns);
  assert(adds == 2 && rule == 1);
  fail_del = 0;
  file_hiding_sync_interfaces(&vpns);
  assert(adds == 3 && rule == 1);
  present = 0;
  fail_del = 1;
  file_hiding_sync_interfaces(&vpns);
  assert(rule == 1);
  fail_del = 0;
  file_hiding_sync_interfaces(&vpns);
  assert(rule == 0);
  present = 1;
  file_hiding_sync_interfaces(&vpns);
  assert(rule == 1);
  file_hiding_mode.susfs_hook_enabled = false;
  susfs_sync_interfaces(&vpns);
  assert(rule == 0);
  return 0;
}
