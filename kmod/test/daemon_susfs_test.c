#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../daemon/susfs_cache.h"
#include "../../daemon/susfs_cli.h"
#define SUSFS_HISTORY_MAX_LOOPS 2
#include "../../daemon/susfs_history.h"

static void test_loop_history(void) {
  char dir[] = "/tmp/vpnhide-history-XXXXXX";
  char file[PATH_MAX];
  FILE *fp;

  assert(mkdtemp(dir));
  assert(snprintf(file, sizeof(file), "%s/history", dir) > 0);
  assert(susfs_history_reserve(file, "boot-a", "/path/a") == 1);
  assert(susfs_history_reserve(file, "boot-a", "/path/a") == 0);
  assert(susfs_history_reserve(file, "boot-a", "/path/b") == 1);
  assert(susfs_history_reserve(file, "boot-b", "/path/a") == 1);
  assert(susfs_history_cancel(file, "boot-a", "/path/a") == 0);
  assert(susfs_history_reserve(file, "boot-a", "/path/a") == 1);
  assert(susfs_history_reserve(file, "boot-b", "/path/a") == 0);
  assert(susfs_history_reserve(file, "boot-a", "/path/c") < 0 &&
         errno == ENOSPC);
  assert(susfs_history_reserve(file, "boot-a", "/bad\npath") < 0);
  fp = fopen(file, "a");
  assert(fp && fputs("boot-a + /partial", fp) >= 0 && fclose(fp) == 0);
  assert(susfs_history_reserve(file, "boot-a", "/path/c") < 0);
  assert(susfs_history_reserve(file, "boot-c", "/path/c") == 1);
  assert(unlink(file) == 0);
  assert(rmdir(dir) == 0);
  assert(susfs_history_reserve("/nonexistent-dir/journal", "boot-a",
                               "/path/a") < 0);
}

static void test_config_modes(void) {
  struct susfs_file_hiding_mode mode = {.susfs_hook_enabled = true};

  susfs_parse_config_buffer(
      "{\"globalConfig\":{\"useNoMountForFileHiding\": true},\"apps\":[]}",
      &mode);
  assert(mode.use_nomount && !susfs_mode_is_susfs_active(&mode));
  susfs_parse_config_buffer("", &mode);
  assert(mode.use_nomount);
  susfs_parse_config_buffer(
      "{\"globalConfig\":{\"useNoMountForFileHiding\": false},\"apps\":[]}",
      &mode);
  assert(susfs_mode_is_susfs_active(&mode));
  susfs_parse_config_buffer(
      "{\"globalConfig\":{\"kernelHookMask\": 0},\"apps\":[]}", &mode);
  assert(!susfs_mode_is_susfs_active(&mode));
}

static void test_ksud_help_and_failure_classification(void) {
  struct susfs_ksud_caps caps;
  struct stat st1, st2;
  struct susfs_exec_result r;

  /* Loop-only help must NOT falsely report add-sus-path. */
  memset(&caps, 0, sizeof(caps));
  susfs_parse_ksud_help("Commands:\n  add-sus-path-loop  Add loop path\n",
                        &caps);
  assert(!caps.has_add);
  assert(caps.has_loop);

  /* Both commands advertised. */
  memset(&caps, 0, sizeof(caps));
  susfs_parse_ksud_help(
      "Commands:\n  add-sus-path       Add path\n  add-sus-path-loop  Add loop\n",
      &caps);
  assert(caps.has_add);
  assert(caps.has_loop);

  /* Substring inside another token must not match. */
  memset(&caps, 0, sizeof(caps));
  susfs_parse_ksud_help("my-add-sus-path-extra\nadd-sus-path-loop2\n", &caps);
  assert(!caps.has_add);

  /* Binary upgrade invalidates cached ksud caps. */
  memset(&st1, 0, sizeof(st1));
  memset(&st2, 0, sizeof(st2));
  st1.st_dev = 1;
  st1.st_ino = 100;
  st1.st_mtime = 1000;
  st2 = st1;
  st2.st_mtime = 2000;
  caps.checked = true;
  caps.dev = st1.st_dev;
  caps.ino = st1.st_ino;
  caps.mtime_sec = st1.st_mtime;
  assert(susfs_ksud_caps_match_stat(&caps, &st1));
  assert(!susfs_ksud_caps_match_stat(&caps, &st2));

  /* Single-path EACCES/generic nonzero must NOT trigger shared cooldown;
   * ENOSPC (28) and timeout MUST trigger shared cooldown. */
  memset(&r, 0, sizeof(r));
  r.status = SUSFS_EXEC_NONZERO;
  r.exit_code = EACCES;
  assert(!susfs_exec_triggers_shared_cooldown(&r));

  r.exit_code = ENOSPC;
  assert(susfs_exec_triggers_shared_cooldown(&r));

  r.exit_code = 127;
  assert(susfs_exec_triggers_shared_cooldown(&r));

  r.status = SUSFS_EXEC_TIMEOUT;
  assert(susfs_exec_triggers_shared_cooldown(&r));

  r.status = SUSFS_EXEC_SIGNALED;
  r.term_signal = SIGKILL;
  assert(!susfs_exec_triggers_shared_cooldown(&r));
}

static void test_subprocess_runner(void) {
  char out[64];
  struct susfs_exec_result res;
  char *ok_argv[] = {
      "/bin/sh", "-c", "printf 'add-sus-path\\nadd-sus-path-loop\\n'", NULL};
  char *err_argv[] = {"/bin/sh", "-c", "exit 28", NULL};
  char *sig_argv[] = {"/bin/sh", "-c", "kill -TERM $$", NULL};
  char *trunc_argv[] = {
      "/bin/sh", "-c",
      "printf '0123456789012345678901234567890123456789012345678901234567890123456789'",
      NULL};
  char *hang_argv[] = {"/bin/sh", "-c", "sleep 5", NULL};
  char *flood_argv[] = {"/bin/sh", "-c", "while true; do printf 'aaaaaaaa'; done",
                        NULL};

  res = susfs_run_argv(ok_argv, out, sizeof(out), 1000);
  assert(res.status == SUSFS_EXEC_OK);
  assert(!res.truncated);
  assert(susfs_help_has_command(out, "add-sus-path"));
  assert(susfs_help_has_command(out, "add-sus-path-loop"));

  res = susfs_run_argv(err_argv, NULL, 0, 1000);
  assert(res.status == SUSFS_EXEC_NONZERO);
  assert(res.exit_code == 28);
  assert(susfs_exec_triggers_shared_cooldown(&res));

  res = susfs_run_argv(sig_argv, NULL, 0, 1000);
  assert(res.status == SUSFS_EXEC_SIGNALED);
  assert(res.term_signal == SIGTERM);

  res = susfs_run_argv(trunc_argv, out, sizeof(out), 1000);
  assert(res.status == SUSFS_EXEC_OK);
  assert(res.truncated);

  /* Silent hanging child must time out promptly and be reaped cleanly. */
  unsigned long long start = susfs_monotonic_ms();
  res = susfs_run_argv(hang_argv, out, sizeof(out), 120);
  unsigned long long elapsed = susfs_monotonic_ms() - start;
  assert(res.status == SUSFS_EXEC_TIMEOUT);
  assert(elapsed < 1000);

  /* Continuous stdout flood must also obey deadline without stalling. */
  start = susfs_monotonic_ms();
  res = susfs_run_argv(flood_argv, out, sizeof(out), 120);
  elapsed = susfs_monotonic_ms() - start;
  assert(res.status == SUSFS_EXEC_TIMEOUT);
  assert(elapsed < 1000);

  /* Distinguish exec failure from a successfully executed command exiting 127. */
  char *missing_argv[] = {"/nonexistent/vpnhide_missing_cli", NULL};
  res = susfs_run_argv(missing_argv, NULL, 0, 1000);
  assert(res.status == SUSFS_EXEC_EXEC_FAILED);
  assert(res.err_no == ENOENT);
  assert(susfs_exec_triggers_shared_cooldown(&res));
  char *exit127_argv[] = {"/bin/sh", "-c", "exit 127", NULL};
  res = susfs_run_argv(exit127_argv, NULL, 0, 1000);
  assert(res.status == SUSFS_EXEC_NONZERO && res.exit_code == 127);
}

int main(void) {
  test_loop_history();
  test_config_modes();
  test_ksud_help_and_failure_classification();
  test_subprocess_runner();
  return 0;
}
