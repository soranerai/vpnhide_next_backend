#include <assert.h>
#include "../../daemon/daemon.h"
#include "../../daemon/susfs_cli.h"
#include "../../daemon/susfs_history.h"

#define SUSFS_LOOP_JOURNAL "/tmp/vpnhide-builtin-test/history"
#define SUSFS_BOOT_ID_FILE "/tmp/vpnhide-builtin-test/boot"

static ino_t test_inode = 10;
static int loops, adds, loop_only;
static int guard_loaded;
static enum susfs_exec_status loop_status;
static unsigned long long clock_ms = 100000;

static int mock_access(const char *path, int mode) {
  (void)mode;
  if (!strcmp(path, "/sys/module/susfs_guard_lkm"))
    return guard_loaded ? 0 : -1;
  if (!strcmp(path, "/data/adb/ksu/bin/ksu_susfs"))
    return loop_only ? -1 : 0;
  if (!strcmp(path, "/data/adb/ksu/bin/ksud"))
    return loop_only ? 0 : -1;
  return -1;
}

static int mock_stat(const char *path, struct stat *st) {
  memset(st, 0, sizeof(*st));
  if (!strcmp(path, "/data/adb/ksu/bin/ksud")) {
    st->st_dev = 4;
    st->st_ino = 5;
    return 0;
  }
  if (!strcmp(path, "/sys/class/net/test0") ||
      !strcmp(path, "/sys/class/net/test1")) {
    st->st_dev = 1;
    st->st_ino = test_inode;
    return 0;
  }
  errno = ENOENT;
  return -1;
}

static char *mock_realpath(const char *path, char *out) {
  (void)path;
  (void)out;
  return NULL;
}

static struct susfs_exec_result mock_run_argv(char *const argv[], char *out,
                                               size_t size,
                                               unsigned long long timeout) {
  struct susfs_exec_result result = {0};
  const char *cmd = argv[1];
  (void)timeout;
  if (!strcmp(cmd, "susfs")) {
    cmd = argv[2];
    if (!strcmp(cmd, "--help")) {
      snprintf(out, size, "add-sus-path-loop\n");
      return result;
    }
  }
  if (strstr(cmd, "loop")) {
    loops++;
    result.status = loop_status;
  } else
    adds++;
  return result;
}

unsigned long long daemon_get_time_ms(void) { return clock_ms; }
#define access mock_access
#define stat(...) mock_stat(__VA_ARGS__)
#define realpath mock_realpath
#define susfs_run_argv mock_run_argv
#include "../../daemon/file_hiding.c"
#undef stat

static void write_boot(const char *boot) {
  FILE *fp = fopen(SUSFS_BOOT_ID_FILE, "w");
  assert(fp && fprintf(fp, "%s\n", boot) > 0 && !fclose(fp));
}

int main(void) {
  struct vpnhide_vpn_ifindexes vpns = {0};
  (void)mkdir("/tmp/vpnhide-builtin-test", 0700);
  unlink(SUSFS_LOOP_JOURNAL);
  write_boot("boot-a");
  vpns.count = 1;
  strcpy(vpns.vpns[0].name, "test0");

  susfs_sync_interfaces(&vpns);
  assert(loops == 1 && adds == 1);
  susfs_sync_interfaces(&vpns);
  assert(loops == 1 && adds == 1);
  test_inode++;
  susfs_sync_interfaces(&vpns);
  assert(loops == 1 && adds == 2);
  susfs_cache_ready = false; /* daemon restart */
  susfs_sync_interfaces(&vpns);
  assert(loops == 1 && adds == 3);
  write_boot("boot-b");
  susfs_cache_ready = false;
  susfs_sync_interfaces(&vpns);
  assert(loops == 2 && adds == 4);

  /* ksud advertising only loop still gets one registration per boot. */
  write_boot("boot-c");
  loop_only = 1;
  susfs_tool = NULL;
  ksud_tool = NULL;
  memset(&ksud_caps, 0, sizeof(ksud_caps));
  susfs_cache_ready = false;
  susfs_sync_interfaces(&vpns);
  assert(loops == 3 && adds == 4);

  /* Unknown outcome remains reserved even after a daemon restart. */
  write_boot("boot-d");
  loop_status = SUSFS_EXEC_SIGNALED;
  susfs_cache_ready = false;
  susfs_sync_interfaces(&vpns);
  assert(loops == 4);
  loop_status = SUSFS_EXEC_OK;
  susfs_cache_ready = false;
  susfs_sync_interfaces(&vpns);
  assert(loops == 4);

  /* A failed fork is known not to have registered a loop and is retryable. */
  write_boot("boot-e");
  loop_status = SUSFS_EXEC_FORK_FAILED;
  susfs_cache_ready = false;
  susfs_sync_interfaces(&vpns);
  assert(loops == 5);
  loop_status = SUSFS_EXEC_OK;
  susfs_cooldown_until_ms = 0;
  susfs_cache_ready = false;
  susfs_sync_interfaces(&vpns);
  assert(loops == 6);
  test_inode++;
  susfs_sync_interfaces(&vpns);
  assert(loops == 6 && adds == 4);
  susfs_cache_ready = false;
  susfs_sync_interfaces(&vpns);
  assert(loops == 6 && adds == 4);

  write_boot("boot-exec-failure");
  loop_status = SUSFS_EXEC_EXEC_FAILED;
  susfs_cache_ready = false;
  susfs_sync_interfaces(&vpns);
  assert(loops == 7);
  loop_status = SUSFS_EXEC_OK;
  susfs_cooldown_until_ms = 0;
  susfs_cache_ready = false;
  susfs_sync_interfaces(&vpns);
  assert(loops == 8);

  /* A temporary journal/boot-ID error must not suppress a later loop. */
  loop_only = 0;
  susfs_tool = NULL;
  susfs_cache_ready = false;
  assert(!unlink(SUSFS_BOOT_ID_FILE));
  susfs_sync_interfaces(&vpns);
  assert(loops == 8 && adds == 5);
  write_boot("boot-f");
  susfs_sync_interfaces(&vpns);
  assert(loops == 8 && adds == 5);
  clock_ms += 60001;
  susfs_sync_interfaces(&vpns);
  assert(loops == 9 && adds == 6);

  /* A failed journal must not starve ordinary adds for later paths. */
  susfs_cache_ready = false;
  susfs_loop_retry_ms = 0;
  assert(!unlink(SUSFS_BOOT_ID_FILE));
  vpns.count = 2;
  strcpy(vpns.vpns[1].name, "test1");
  susfs_sync_interfaces(&vpns);
  assert(loops == 9 && adds == 8);
  write_boot("boot-g");
  clock_ms += 60001;
  susfs_sync_interfaces(&vpns);
  assert(loops == 11 && adds == 10);

  /* Guard with its proc interface disabled uses plain add, never loop. */
  guard_loaded = 1;
  susfs_cache_ready = false;
  susfs_lkm_seen = false;
  susfs_sync_interfaces(&vpns);
  assert(loops == 11 && adds == 12);

  assert(!unlink(SUSFS_LOOP_JOURNAL));
  assert(!unlink(SUSFS_BOOT_ID_FILE));
  assert(!rmdir("/tmp/vpnhide-builtin-test"));
  return 0;
}
