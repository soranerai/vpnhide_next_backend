#include <assert.h>
#include "../../daemon/daemon.h"

static int rule, adds, dels, fail_del, present = 1;
static int node_present = 1, fail_add;
static ino_t node_inode = 100;
static unsigned long long clock_ms = 100000;
static ino_t fake_inode = 10;
static const char *target = "/sys/class/net/test0";

static int mock_access(const char *path, int mode) {
  (void)mode;
  return strcmp(path, "/proc/susfs_path") ? -1 : 0;
}

static int mock_stat(const char *path, struct stat *st) {
  memset(st, 0, sizeof(*st));
  if (!strcmp(path, "/proc/susfs_path")) {
    if (!node_present) {
      errno = ENOENT;
      return -1;
    }
    st->st_dev = 2;
    st->st_ino = node_inode;
    return 0;
  }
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
  char expected[PATH_MAX + 8];
  (void)fd;
  if (!strncmp(buf, "del ", 4)) {
    snprintf(expected, sizeof(expected), "del %s\n", target);
    assert(n == strlen(expected) && !memcmp(buf, expected, n));
    dels++;
    if (fail_del) {
      errno = EIO;
      return -1;
    }
    rule = 0;
  } else if (!strncmp(buf, "add ", 4)) {
    snprintf(expected, sizeof(expected), "add %s\n", target);
    assert(n == strlen(expected) && !memcmp(buf, expected, n));
    adds++;
    if (fail_add) {
      errno = ENOSPC;
      return -1;
    }
    rule++;
  } else {
    assert(0);
  }
  return n;
}

unsigned long long daemon_get_time_ms(void) { return clock_ms; }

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
  clock_ms += 60001;
  file_hiding_sync_interfaces(&vpns);
  assert(adds == 3 && rule == 1);
  present = 0;
  fail_del = 1;
  file_hiding_sync_interfaces(&vpns);
  assert(rule == 1);
  fail_del = 0;
  clock_ms += 60001;
  file_hiding_sync_interfaces(&vpns);
  assert(rule == 0);
  present = 1;
  file_hiding_sync_interfaces(&vpns);
  assert(rule == 1);
  file_hiding_mode.susfs_hook_enabled = false;
  susfs_sync_interfaces(&vpns);
  assert(rule == 0);

  file_hiding_mode.susfs_hook_enabled = true;
  susfs_sync_interfaces(&vpns);
  assert(rule == 1);
  /* Reload wipes the kernel table while the VPN inode remains unchanged. */
  rule = 0;
  node_inode++;
  susfs_sync_interfaces(&vpns);
  assert(rule == 1);

  /* An unavailable control node must preserve cleanup until it returns. */
  node_present = 0;
  present = 0;
  susfs_sync_interfaces(&vpns);
  assert(rule == 1);
  node_present = 1;
  susfs_sync_interfaces(&vpns);
  assert(rule == 0);

  /* A failed first delete is also retained if the path then disappears. */
  present = 1;
  rule = 1;
  fail_del = 1;
  susfs_sync_interfaces(&vpns);
  present = 0;
  fail_del = 0;
  clock_ms += 60001;
  int deletes_before_recovery = dels;
  susfs_sync_interfaces(&vpns);
  assert(dels == deletes_before_recovery + 1 && rule == 0);
  assert(susfs_cache_find_active(&susfs_cache, target) == NULL);

  /* ENOSPC backs off additions without suppressing later deletions. */
  present = 1;
  fail_add = 1;
  susfs_sync_interfaces(&vpns);
  int attempts = adds;
  susfs_sync_interfaces(&vpns);
  assert(adds == attempts);
  present = 0;
  int delete_attempts = dels;
  susfs_sync_interfaces(&vpns);
  assert(dels == delete_attempts + 1);

  /* Path-specific errors do not stop unrelated paths. */
  susfs_lkm_io_retry_ms = 0;
  susfs_lkm_open_failed = false;
  errno = ENOENT;
  susfs_lkm_failed("add", target);
  assert(susfs_lkm_io_retry_ms == 0);
  errno = EINVAL;
  susfs_lkm_failed("add", target);
  assert(susfs_lkm_io_retry_ms == 0);
  susfs_lkm_open_failed = true;
  errno = ENOENT;
  susfs_lkm_failed("add", target);
  assert(susfs_lkm_io_retry_ms > clock_ms);
  return 0;
}
