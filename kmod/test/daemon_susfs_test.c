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

static void test_inode_churn_updates_in_place(void) {
  struct susfs_active_entry active[16];
  struct susfs_loop_entry loop[32];
  struct susfs_cache cache;
  int loop_calls = 0;
  int add_calls = 0;
  int i;

  susfs_cache_init(&cache, active, 16, loop, 32);

  /* First registration uses LOOP; 200 subsequent inode changes reuse the same
   * single active slot and invoke plain ADD without duplicating LOOP. */
  for (i = 1; i <= 201; i++) {
    enum susfs_action act;

    susfs_cache_begin_sync(&cache);
    susfs_cache_mark_present(&cache, "/proc/sys/net/ipv4/conf/tun0");
    susfs_cache_sweep_absent(&cache);

    act = susfs_cache_decide(&cache, "/proc/sys/net/ipv4/conf/tun0", 21,
                             (ino_t)(100000 + i), true);
    if (i == 1)
      assert(act == SUSFS_ACTION_LOOP);
    else
      assert(act == SUSFS_ACTION_ADD);

    if (act == SUSFS_ACTION_LOOP)
      loop_calls++;
    else if (act == SUSFS_ACTION_ADD)
      add_calls++;

    susfs_cache_commit(&cache, "/proc/sys/net/ipv4/conf/tun0", 21,
                       (ino_t)(100000 + i), act, true);
    assert(susfs_cache_active_count(&cache) == 1);
    assert(susfs_cache_loop_count(&cache) == 1);
  }

  assert(loop_calls == 1);
  assert(add_calls == 200);

  /* Repeated sync with unchanged (dev, ino) issues zero actions. */
  susfs_cache_begin_sync(&cache);
  susfs_cache_mark_present(&cache, "/proc/sys/net/ipv4/conf/tun0");
  susfs_cache_sweep_absent(&cache);
  assert(susfs_cache_decide(&cache, "/proc/sys/net/ipv4/conf/tun0", 21,
                            (ino_t)(100000 + 201), true) == SUSFS_ACTION_NONE);

  /* Changing only dev triggers plain ADD and still keeps 1 active slot. */
  assert(susfs_cache_decide(&cache, "/proc/sys/net/ipv4/conf/tun0", 22,
                            (ino_t)(100000 + 201), true) == SUSFS_ACTION_ADD);
  susfs_cache_commit(&cache, "/proc/sys/net/ipv4/conf/tun0", 22,
                     (ino_t)(100000 + 201), SUSFS_ACTION_ADD, true);
  assert(susfs_cache_active_count(&cache) == 1);
  assert(susfs_cache_loop_count(&cache) == 1);

  susfs_cache_destroy(&cache);
}

static void test_interface_down_up_and_reused_inode(void) {
  struct susfs_active_entry active[16];
  struct susfs_loop_entry loop[32];
  struct susfs_cache cache;

  susfs_cache_init(&cache, active, 16, loop, 32);

  /* tun0 appears */
  susfs_cache_begin_sync(&cache);
  susfs_cache_mark_present(&cache, "/sys/class/net/tun0");
  susfs_cache_sweep_absent(&cache);
  assert(susfs_cache_decide(&cache, "/sys/class/net/tun0", 22, 500, true) ==
         SUSFS_ACTION_LOOP);
  susfs_cache_commit(&cache, "/sys/class/net/tun0", 22, 500, SUSFS_ACTION_LOOP,
                     true);
  assert(susfs_cache_active_count(&cache) == 1);
  assert(susfs_cache_loop_count(&cache) == 1);

  /* Empty snapshot: tun0 disappeared -> active cleared, loop history kept. */
  susfs_cache_begin_sync(&cache);
  assert(susfs_cache_sweep_absent(&cache) == 1);
  assert(susfs_cache_active_count(&cache) == 0);
  assert(susfs_cache_loop_count(&cache) == 1);

  /* tun0 reappears with the exact same (dev, ino): still uses plain ADD. */
  susfs_cache_begin_sync(&cache);
  susfs_cache_mark_present(&cache, "/sys/class/net/tun0");
  susfs_cache_sweep_absent(&cache);
  assert(susfs_cache_decide(&cache, "/sys/class/net/tun0", 22, 500, true) ==
         SUSFS_ACTION_ADD);
  susfs_cache_commit(&cache, "/sys/class/net/tun0", 22, 500, SUSFS_ACTION_ADD,
                     true);
  assert(susfs_cache_active_count(&cache) == 1);
  assert(susfs_cache_loop_count(&cache) == 1);

  susfs_cache_destroy(&cache);
}

static void test_prefix_and_realpath_isolation(void) {
  struct susfs_active_entry active[16];
  struct susfs_loop_entry loop[32];
  struct susfs_cache cache;

  susfs_cache_init(&cache, active, 16, loop, 32);

  /* Sync tun1 and tun10 with distinct literal and realpath entries. */
  susfs_cache_begin_sync(&cache);
  susfs_cache_sweep_absent(&cache);
  susfs_cache_commit(&cache, "/sys/class/net/tun1", 22, 10, SUSFS_ACTION_LOOP,
                     true);
  susfs_cache_commit(&cache, "/sys/devices/virtual/net/tun1", 22, 10,
                     SUSFS_ACTION_LOOP, true);
  susfs_cache_commit(&cache, "/sys/class/net/tun10", 22, 20, SUSFS_ACTION_LOOP,
                     true);
  susfs_cache_commit(&cache, "/sys/devices/virtual/net/tun10", 22, 20,
                     SUSFS_ACTION_LOOP, true);
  assert(susfs_cache_active_count(&cache) == 4);

  /* tun1 disappears, tun10 stays: only tun1's two entries are swept. */
  susfs_cache_begin_sync(&cache);
  susfs_cache_mark_present(&cache, "/sys/class/net/tun10");
  susfs_cache_mark_present(&cache, "/sys/devices/virtual/net/tun10");
  assert(susfs_cache_sweep_absent(&cache) == 2);
  assert(susfs_cache_active_count(&cache) == 2);
  assert(susfs_cache_decide(&cache, "/sys/class/net/tun10", 22, 20, true) ==
         SUSFS_ACTION_NONE);
  assert(susfs_cache_decide(&cache, "/sys/devices/virtual/net/tun10", 22, 20,
                            true) == SUSFS_ACTION_NONE);
  assert(susfs_cache_loop_count(&cache) == 4);

  susfs_cache_destroy(&cache);
}

static void test_loop_history_never_evicts_committed_paths(void) {
  struct susfs_active_entry active[4];
  struct susfs_loop_entry loop[2];
  struct susfs_cache cache;
  char *copy = NULL;
  size_t slot;

  susfs_cache_init(&cache, active, 4, loop, 2);

  susfs_cache_begin_sync(&cache);
  slot = susfs_cache_reserve_loop_slot(&cache, "/p1", &copy);
  assert(slot != (size_t)-1 && copy != NULL);
  susfs_cache_commit_reserved_loop(&cache, slot, copy);
  susfs_cache_upsert_active(&cache, "/p1", 1, 1);

  slot = susfs_cache_reserve_loop_slot(&cache, "/p2", &copy);
  assert(slot != (size_t)-1 && copy != NULL);
  susfs_cache_commit_reserved_loop(&cache, slot, copy);
  susfs_cache_upsert_active(&cache, "/p2", 1, 2);
  assert(susfs_cache_loop_count(&cache) == 2);

  /* 3rd distinct path cannot evict /p1 or /p2: reservation fails cleanly. */
  slot = susfs_cache_reserve_loop_slot(&cache, "/p3", &copy);
  assert(slot == (size_t)-1 && copy == NULL);
  assert(susfs_cache_has_loop(&cache, "/p1"));
  assert(susfs_cache_has_loop(&cache, "/p2"));
  assert(!susfs_cache_has_loop(&cache, "/p3"));

  /* /p1 goes away and returns: still uses ADD, never re-issues LOOP. */
  susfs_cache_begin_sync(&cache);
  susfs_cache_sweep_absent(&cache);
  assert(susfs_cache_decide(&cache, "/p1", 1, 1, true) == SUSFS_ACTION_ADD);

  susfs_cache_destroy(&cache);
}

static void test_full_capacity_eviction_and_config_parsing(void) {
  struct susfs_active_entry active[2];
  struct susfs_loop_entry loop[6];
  struct susfs_cache cache;
  struct susfs_file_hiding_mode mode = {.susfs_hook_enabled = true,
                                        .use_nomount = false};

  susfs_cache_init(&cache, active, 2, loop, 6);

  /* Fill 2-slot active cache with p1 and p2. */
  susfs_cache_begin_sync(&cache);
  susfs_cache_commit(&cache, "/p1", 1, 1, SUSFS_ACTION_LOOP, true);
  susfs_cache_commit(&cache, "/p2", 1, 2, SUSFS_ACTION_LOOP, true);
  assert(susfs_cache_active_count(&cache) == 2);

  /* Replace both in one snapshot: sweep clears old 2 before inserting new 2. */
  susfs_cache_begin_sync(&cache);
  susfs_cache_mark_present(&cache, "/p3");
  susfs_cache_mark_present(&cache, "/p4");
  assert(susfs_cache_sweep_absent(&cache) == 2);
  assert(susfs_cache_active_count(&cache) == 0);
  susfs_cache_commit(&cache, "/p3", 1, 3, SUSFS_ACTION_LOOP, true);
  susfs_cache_commit(&cache, "/p4", 1, 4, SUSFS_ACTION_LOOP, true);
  assert(susfs_cache_active_count(&cache) == 2);
  assert(susfs_cache_loop_count(&cache) == 4);

  /* Adding a 3rd entry into a 2-slot active cache evicts an existing slot
   * cleanly rather than failing to cache. */
  susfs_cache_begin_sync(&cache);
  susfs_cache_mark_present(&cache, "/p4");
  susfs_cache_commit(&cache, "/p5", 1, 5, SUSFS_ACTION_LOOP, true);
  assert(susfs_cache_active_count(&cache) == 2);
  assert(susfs_cache_find_active(&cache, "/p4") != NULL);
  assert(susfs_cache_find_active(&cache, "/p5") != NULL);
  assert(susfs_cache_find_active(&cache, "/p3") == NULL);

  /* Config switch to NoMount WITHOUT kernelHookMask must disable active SUSFS,
   * and switching back to NoMount=false WITHOUT kernelHookMask must restore
   * SUSFS so /p4 refreshes via plain ADD. */
  susfs_parse_config_buffer(
      "{\"globalConfig\":{\"useNoMountForFileHiding\": true},\"apps\":[]}",
      &mode);
  assert(mode.use_nomount);
  assert(!susfs_mode_is_susfs_active(&mode));
  /* Truncated/empty config read must preserve the last valid NoMount mode. */
  susfs_parse_config_buffer("", &mode);
  assert(mode.use_nomount);
  assert(!susfs_mode_is_susfs_active(&mode));
  susfs_cache_clear_active(&cache);
  assert(susfs_cache_active_count(&cache) == 0);

  susfs_parse_config_buffer(
      "{\"globalConfig\":{\"useNoMountForFileHiding\": false},\"apps\":[]}",
      &mode);
  assert(!mode.use_nomount);
  assert(susfs_mode_is_susfs_active(&mode));
  assert(susfs_cache_decide(&cache, "/p4", 1, 4, true) == SUSFS_ACTION_ADD);

  /* Explicit kernelHookMask with bit 18 cleared keeps SUSFS off. */
  susfs_parse_config_buffer(
      "{\"globalConfig\":{\"useNoMountForFileHiding\": false,"
      "\"kernelHookMask\": 0},\"apps\":[]}",
      &mode);
  assert(!mode.use_nomount);
  assert(!susfs_mode_is_susfs_active(&mode));

  /* Mid-exec inode change (identity_stable=false): records loop, forgets active
   * so next scan reconciles with plain ADD. */
  susfs_cache_commit(&cache, "/p6", 1, 6, SUSFS_ACTION_LOOP, false);
  assert(susfs_cache_find_active(&cache, "/p6") == NULL);
  assert(susfs_cache_decide(&cache, "/p6", 1, 7, true) == SUSFS_ACTION_ADD);

  susfs_cache_destroy(&cache);
}

static void test_loop_only_ksud_no_duplicate_loop(void) {
  struct susfs_active_entry active[8];
  struct susfs_loop_entry loop[8];
  struct susfs_cache cache;

  susfs_cache_init(&cache, active, 8, loop, 8);

  /* First time: LOOP even when has_plain_add == false. */
  susfs_cache_begin_sync(&cache);
  assert(susfs_cache_decide(&cache, "/proc/sys/net/ipv4/conf/tun0", 21, 100,
                            false) == SUSFS_ACTION_LOOP);
  susfs_cache_commit(&cache, "/proc/sys/net/ipv4/conf/tun0", 21, 100,
                     SUSFS_ACTION_LOOP, true);

  /* Subsequent inode change with loop-only ksud: do NOT re-issue LOOP. */
  susfs_cache_begin_sync(&cache);
  susfs_cache_mark_present(&cache, "/proc/sys/net/ipv4/conf/tun0");
  susfs_cache_sweep_absent(&cache);
  assert(susfs_cache_decide(&cache, "/proc/sys/net/ipv4/conf/tun0", 21, 101,
                            false) == SUSFS_ACTION_NONE);

  susfs_cache_destroy(&cache);
}

static void test_ksud_help_and_failure_classification(void) {
  struct susfs_ksud_caps caps;
  struct stat st1, st2;
  struct susfs_exec_result r;

  /* Loop-only help must NOT falsely report add-sus-path. */
  memset(&caps, 0, sizeof(caps));
  susfs_parse_ksud_help("Commands:\n  add-sus-path-loop  Add loop path\n",
                        &caps);
  assert(caps.has_loop);
  assert(!caps.has_add);

  /* Both commands advertised. */
  memset(&caps, 0, sizeof(caps));
  susfs_parse_ksud_help(
      "Commands:\n  add-sus-path       Add path\n  add-sus-path-loop  Add loop\n",
      &caps);
  assert(caps.has_loop);
  assert(caps.has_add);

  /* Substring inside another token must not match. */
  memset(&caps, 0, sizeof(caps));
  susfs_parse_ksud_help("my-add-sus-path-extra\nadd-sus-path-loop2\n", &caps);
  assert(!caps.has_loop);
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
  assert(!susfs_exec_outcome_unknown(&r));

  r.exit_code = ENOSPC;
  assert(susfs_exec_triggers_shared_cooldown(&r));
  assert(!susfs_exec_outcome_unknown(&r));

  r.exit_code = 127;
  assert(susfs_exec_triggers_shared_cooldown(&r));
  assert(!susfs_exec_outcome_unknown(&r));

  r.status = SUSFS_EXEC_TIMEOUT;
  assert(susfs_exec_triggers_shared_cooldown(&r));
  assert(susfs_exec_outcome_unknown(&r));

  r.status = SUSFS_EXEC_SIGNALED;
  r.term_signal = SIGKILL;
  assert(!susfs_exec_triggers_shared_cooldown(&r));
  assert(susfs_exec_outcome_unknown(&r));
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
  assert(susfs_exec_outcome_unknown(&res));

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

  /* Missing binary returns exit 127 and triggers shared cooldown. */
  char *missing_argv[] = {"/nonexistent/vpnhide_missing_cli", NULL};
  res = susfs_run_argv(missing_argv, NULL, 0, 1000);
  assert(res.status == SUSFS_EXEC_NONZERO);
  assert(res.exit_code == 127);
  assert(susfs_exec_triggers_shared_cooldown(&res));
}

int main(void) {
  test_inode_churn_updates_in_place();
  test_interface_down_up_and_reused_inode();
  test_prefix_and_realpath_isolation();
  test_loop_history_never_evicts_committed_paths();
  test_full_capacity_eviction_and_config_parsing();
  test_loop_only_ksud_no_duplicate_loop();
  test_ksud_help_and_failure_classification();
  test_subprocess_runner();
  return 0;
}
