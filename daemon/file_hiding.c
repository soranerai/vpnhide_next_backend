#include "daemon.h"
#include "susfs_cache.h"
#include "susfs_cli.h"

static void susfs_log_error(const char *format, ...);

/* A VPN interface can disappear and be recreated under the same name, and
 * proc_sysctl paths can receive fresh inodes after dcache eviction. Keep
 * per-path loop-registration history separate from the active (dev, ino)
 * cache so inode churn updates entries in place and uses plain add_sus_path
 * rather than duplicating loop rules. */
#define SUSFS_MAX_PATHS (MAX_ACTIVE_VPNS * 8)
#define SUSFS_MAX_SNAPSHOT_PATHS (MAX_ACTIVE_VPNS * 7)
#define SUSFS_LOOP_HISTORY_CAP 512
#define SUSFS_RETRY_LOG_MS (60ULL * 1000ULL)
#define SUSFS_CMD_TIMEOUT_MS 2000ULL

static struct susfs_active_entry susfs_active_slots[SUSFS_MAX_PATHS];
static struct susfs_loop_entry susfs_loop_slots[SUSFS_LOOP_HISTORY_CAP];
static struct susfs_cache susfs_cache;
static bool susfs_cache_ready;

static const char *const susfs_tool_candidates[] = {
    "/data/adb/ksu/bin/ksu_susfs",
    "/data/adb/ksu/bin/susfs",
};
static const char *const ksud_tool_candidates[] = {
    "/data/adb/ksu/bin/ksud",
    "/data/adb/ksud",
};
static const char *susfs_tool;
static const char *ksud_tool;
static struct susfs_ksud_caps ksud_caps;
static unsigned long long susfs_last_error_log;
static unsigned long long susfs_cooldown_until_ms;
static const char *susfs_config_path;
static struct susfs_file_hiding_mode file_hiding_mode = {
    .susfs_hook_enabled = true,
    .use_nomount = false,
};

void file_hiding_set_config_path(const char *config_path) {
  susfs_config_path = config_path;
}

static void susfs_ensure_cache_init(void) {
  if (!susfs_cache_ready) {
    susfs_cache_init(&susfs_cache, susfs_active_slots, SUSFS_MAX_PATHS,
                     susfs_loop_slots, SUSFS_LOOP_HISTORY_CAP);
    susfs_cache_ready = true;
  }
}

static const char *const nomount_tool_candidates[] = {
    "/data/adb/modules/nomount/bin/nm",
};
static const char *nomount_tool;

/* Bit 18 remains a compatibility/configuration bit, but is no longer read by
 * the kernel.  The daemon owns this decision because SUSFS is userspace-
 * commanded and its path rules are not part of the kmod policy snapshot. */
static void susfs_refresh_enabled(void) {
  FILE *file;
  char buffer[131072];
  size_t length;

  if (!susfs_config_path || !susfs_config_path[0]) {
    file_hiding_mode.susfs_hook_enabled = true;
    file_hiding_mode.use_nomount = false;
    return;
  }
  file = fopen(susfs_config_path, "r");
  if (!file)
    return;
  length = fread(buffer, 1, sizeof(buffer) - 1, file);
  fclose(file);
  buffer[length] = '\0';
  susfs_parse_config_buffer(buffer, &file_hiding_mode);
}

static const char *nomount_find_tool(void) {
  size_t i;

  if (nomount_tool)
    return nomount_tool;
  for (i = 0;
       i < sizeof(nomount_tool_candidates) / sizeof(nomount_tool_candidates[0]);
       i++) {
    if (access(nomount_tool_candidates[i], X_OK) == 0) {
      nomount_tool = nomount_tool_candidates[i];
      return nomount_tool;
    }
  }
  return NULL;
}

static int nomount_run_rule(const char *path) {
  const char *tool = nomount_find_tool();
  int status;
  pid_t pid;
  unsigned long long deadline;

  if (!tool) {
    susfs_log_error(
        "NoMount binary not found at /data/adb/modules/nomount/bin/nm");
    return -ENOENT;
  }
  pid = fork();
  if (pid < 0)
    return -errno;
  if (pid == 0) {
    execl(tool, tool, "rule", "add", "--whiteout", path, (char *)NULL);
    _exit(127);
  }

  deadline = daemon_get_time_ms() + 2000;
  for (;;) {
    pid_t waited = waitpid(pid, &status, WNOHANG);
    if (waited == pid)
      break;
    if (waited < 0) {
      if (errno == EINTR)
        continue;
      return -errno;
    }
    if (daemon_get_time_ms() >= deadline) {
      kill(pid, SIGKILL);
      waitpid(pid, &status, 0);
      return -ETIMEDOUT;
    }
    usleep(10000);
  }
  return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -EIO;
}

static const char *susfs_find_tool(void) {
  size_t i;

  if (susfs_tool) {
    if (access(susfs_tool, X_OK) == 0)
      return susfs_tool;
    susfs_tool = NULL;
  }
  for (i = 0;
       i < sizeof(susfs_tool_candidates) / sizeof(susfs_tool_candidates[0]);
       i++) {
    if (access(susfs_tool_candidates[i], X_OK) == 0) {
      susfs_tool = susfs_tool_candidates[i];
      return susfs_tool;
    }
  }
  return NULL;
}

static int susfs_stat_path(const char *path, struct stat *st) {
  int rc;

  do {
    rc = stat(path, st);
  } while (rc < 0 && errno == EINTR);
  return rc;
}

/* SukiSU Nova exposes SUSFS through ksud. Probe its advertised subcommands
 * with complete-token matching so add-sus-path-loop does not imply
 * add-sus-path, retry if the probe was interrupted/truncated, and re-probe
 * automatically if the ksud binary changes in place. */
static const char *susfs_find_ksud_tool(bool *has_plain_add,
                                        bool *probe_failed) {
  size_t i;
  char output[8192];
  struct stat st;
  struct susfs_exec_result res;
  char *argv[4];
  const char *candidate = NULL;

  if (has_plain_add)
    *has_plain_add = false;
  if (probe_failed)
    *probe_failed = false;

  for (i = 0;
       i < sizeof(ksud_tool_candidates) / sizeof(ksud_tool_candidates[0]);
       i++) {
    if (access(ksud_tool_candidates[i], X_OK) == 0) {
      candidate = ksud_tool_candidates[i];
      break;
    }
  }
  if (!candidate || susfs_stat_path(candidate, &st) < 0) {
    ksud_tool = NULL;
    memset(&ksud_caps, 0, sizeof(ksud_caps));
    return NULL;
  }

  if (ksud_tool && strcmp(ksud_tool, candidate) == 0 &&
      susfs_ksud_caps_match_stat(&ksud_caps, &st)) {
    if (ksud_caps.has_loop) {
      if (has_plain_add)
        *has_plain_add = ksud_caps.has_add;
      return ksud_tool;
    }
    return NULL;
  }

  ksud_tool = candidate;
  memset(&ksud_caps, 0, sizeof(ksud_caps));

  argv[0] = (char *)ksud_tool;
  argv[1] = (char *)"susfs";
  argv[2] = (char *)"--help";
  argv[3] = NULL;
  res = susfs_run_argv(argv, output, sizeof(output), SUSFS_CMD_TIMEOUT_MS);

  if (res.status != SUSFS_EXEC_OK || res.truncated) {
    if (probe_failed)
      *probe_failed = true;
    susfs_log_error(
        "ksud susfs --help probe failed (status=%d, exit=%d, truncated=%d)",
        (int)res.status, res.exit_code, res.truncated ? 1 : 0);
    return NULL;
  }

  ksud_caps.checked = true;
  ksud_caps.dev = st.st_dev;
  ksud_caps.ino = st.st_ino;
  ksud_caps.mtime_sec = st.st_mtime;
  susfs_parse_ksud_help(output, &ksud_caps);

  if (ksud_caps.has_loop) {
    if (has_plain_add)
      *has_plain_add = ksud_caps.has_add;
    return ksud_tool;
  }
  return NULL;
}

static void susfs_log_error(const char *format, ...) {
  unsigned long long now = daemon_get_time_ms();
  va_list ap;

  if (susfs_last_error_log && now - susfs_last_error_log < SUSFS_RETRY_LOG_MS)
    return;
  susfs_last_error_log = now;
  fputs("vpnhide-daemon: SUSFS path hiding unavailable: ", stderr);
  va_start(ap, format);
  vfprintf(stderr, format, ap);
  va_end(ap);
  fputc('\n', stderr);
}

static struct susfs_exec_result
susfs_exec_action(const char *tool, bool use_ksud, enum susfs_action action,
                  const char *path) {
  char *argv[5];
  const char *subcmd;
  struct susfs_exec_result res;

  if (use_ksud) {
    subcmd =
        (action == SUSFS_ACTION_LOOP) ? "add-sus-path-loop" : "add-sus-path";
    argv[0] = (char *)tool;
    argv[1] = (char *)"susfs";
    argv[2] = (char *)subcmd;
    argv[3] = (char *)path;
    argv[4] = NULL;
  } else {
    subcmd =
        (action == SUSFS_ACTION_LOOP) ? "add_sus_path_loop" : "add_sus_path";
    argv[0] = (char *)tool;
    argv[1] = (char *)subcmd;
    argv[2] = (char *)path;
    argv[3] = NULL;
  }

  res = susfs_run_argv(argv, NULL, 0, SUSFS_CMD_TIMEOUT_MS);
  if (res.status != SUSFS_EXEC_OK) {
    switch (res.status) {
    case SUSFS_EXEC_TIMEOUT:
      susfs_log_error("%s timed out for %s", subcmd, path);
      break;
    case SUSFS_EXEC_NONZERO:
      susfs_log_error("%s failed for %s (exit=%d)", subcmd, path,
                      res.exit_code);
      break;
    case SUSFS_EXEC_SIGNALED:
      susfs_log_error("%s killed by signal %d for %s", subcmd, res.term_signal,
                      path);
      break;
    default:
      susfs_log_error("%s failed to run for %s (%s)", subcmd, path,
                      strerror(res.err_no));
      break;
    }
  }
  return res;
}

static bool susfs_snapshot_add_path(char paths[][PATH_MAX], size_t *count,
                                    size_t max_paths, const char *path) {
  size_t i;
  size_t len;

  if (!path || !path[0])
    return false;
  for (i = 0; i < *count; i++) {
    if (strcmp(paths[i], path) == 0)
      return true;
  }
  if (*count >= max_paths)
    return false;
  len = strlen(path);
  if (len >= PATH_MAX)
    return false;
  memcpy(paths[*count], path, len + 1);
  (*count)++;
  return true;
}

static void susfs_collect_interface_paths(const char *ifname,
                                          char paths[][PATH_MAX], size_t *count,
                                          size_t max_paths) {
  char path[PATH_MAX];
  char real_path[PATH_MAX];
  const char *const suffixes[] = {
      "/proc/sys/net/ipv4/conf/%s",  "/proc/sys/net/ipv6/conf/%s",
      "/proc/sys/net/ipv4/neigh/%s", "/proc/sys/net/ipv6/neigh/%s",
      "/proc/net/dev_snmp6/%s",
  };
  size_t i;

  if (!ifname || !ifname[0])
    return;
  snprintf(path, sizeof(path), "/sys/class/net/%s", ifname);
  susfs_snapshot_add_path(paths, count, max_paths, path);
  if (realpath(path, real_path))
    susfs_snapshot_add_path(paths, count, max_paths, real_path);
  for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
    snprintf(path, sizeof(path), suffixes[i], ifname);
    susfs_snapshot_add_path(paths, count, max_paths, path);
  }
}

static void susfs_sync_interfaces(const struct vpnhide_vpn_ifindexes *vpns) {
  static char snapshot_paths[SUSFS_MAX_SNAPSHOT_PATHS][PATH_MAX];
  size_t snapshot_count = 0;
  size_t i;
  int vpn_i;
  const char *tool = NULL;
  bool use_ksud = false;
  bool has_plain_add = true;
  bool tool_resolved = false;
  bool skip_cli = false;

  if (!vpns || !susfs_mode_is_susfs_active(&file_hiding_mode))
    return;

  susfs_ensure_cache_init();
  susfs_cache_begin_sync(&susfs_cache);

  /* Phase 1: collect the full snapshot and mark surviving active slots before
   * sweeping vanished interfaces or old realpath targets. */
  for (vpn_i = 0; vpn_i < vpns->count && vpn_i < MAX_ACTIVE_VPNS; vpn_i++) {
    susfs_collect_interface_paths(vpns->vpns[vpn_i].name, snapshot_paths,
                                  &snapshot_count, SUSFS_MAX_SNAPSHOT_PATHS);
  }
  for (i = 0; i < snapshot_count; i++)
    susfs_cache_mark_present(&susfs_cache, snapshot_paths[i]);
  susfs_cache_sweep_absent(&susfs_cache);

  /* Phase 2: check stat/ENOENT for every snapshot path, and reconcile misses
   * against the backend CLI unless shared cooldown is active. */
  for (i = 0; i < snapshot_count; i++) {
    const char *path = snapshot_paths[i];
    struct stat st;
    struct stat post_st;
    struct susfs_active_entry *existing;
    enum susfs_action action;
    struct susfs_exec_result res;
    size_t reserved_slot = (size_t)-1;
    char *reserved_copy = NULL;
    bool identity_stable;

    if (susfs_stat_path(path, &st) < 0) {
      if (errno == ENOENT || errno == ENOTDIR)
        susfs_cache_forget_active(&susfs_cache, path);
      continue;
    }

    if (skip_cli)
      continue;

    /* Fast path: unchanged active identity never needs tool lookup or CLI. */
    existing = susfs_cache_find_active(&susfs_cache, path);
    if (existing && existing->dev == st.st_dev && existing->ino == st.st_ino)
      continue;

    if (!tool_resolved) {
      unsigned long long now = daemon_get_time_ms();
      bool probe_failed = false;

      if (susfs_cooldown_until_ms && now < susfs_cooldown_until_ms) {
        skip_cli = true;
        continue;
      }

      tool = susfs_find_tool();
      if (tool) {
        use_ksud = false;
        has_plain_add = true;
      } else {
        tool = susfs_find_ksud_tool(&has_plain_add, &probe_failed);
        use_ksud = tool != NULL;
      }
      tool_resolved = true;

      if (!tool) {
        if (!probe_failed) {
          susfs_log_error(
              "ksu_susfs command not found; continuing without path hiding");
        }
        susfs_cooldown_until_ms = daemon_get_time_ms() + SUSFS_RETRY_LOG_MS;
        skip_cli = true;
        continue;
      }
    }

    action = susfs_cache_decide(&susfs_cache, path, st.st_dev, st.st_ino,
                                has_plain_add);
    if (action == SUSFS_ACTION_NONE) {
      if (!has_plain_add) {
        susfs_log_error(
            "ksud lacks add-sus-path; skipping loop duplicate for %s", path);
      }
      continue;
    }

    /* Pre-reserve loop history before issuing LOOP so a full history table or
     * OOM never causes a committed LOOP to be forgotten and repeated. */
    if (action == SUSFS_ACTION_LOOP) {
      reserved_slot =
          susfs_cache_reserve_loop_slot(&susfs_cache, path, &reserved_copy);
      if (reserved_slot == (size_t)-1) {
        susfs_log_error("loop history capacity reached; deferring %s", path);
        continue;
      }
    }

    res = susfs_exec_action(tool, use_ksud, action, path);
    if (res.status != SUSFS_EXEC_OK) {
      if (action == SUSFS_ACTION_LOOP) {
        if (susfs_exec_outcome_unknown(&res))
          susfs_cache_commit_reserved_loop(&susfs_cache, reserved_slot,
                                           reserved_copy);
        else
          free(reserved_copy);
      }
      if (susfs_exec_triggers_shared_cooldown(&res)) {
        susfs_cooldown_until_ms = daemon_get_time_ms() + SUSFS_RETRY_LOG_MS;
        skip_cli = true;
      }
      continue;
    }

    susfs_cooldown_until_ms = 0;
    if (action == SUSFS_ACTION_LOOP) {
      susfs_cache_commit_reserved_loop(&susfs_cache, reserved_slot,
                                       reserved_copy);
    }
    identity_stable = susfs_stat_path(path, &post_st) == 0 &&
                      post_st.st_dev == st.st_dev &&
                      post_st.st_ino == st.st_ino;
    if (identity_stable)
      susfs_cache_upsert_active(&susfs_cache, path, st.st_dev, st.st_ino);
    else
      susfs_cache_forget_active(&susfs_cache, path);
  }
}

static void nomount_sync_interface(const char *ifname) {
  char path[PATH_MAX];
  const char *const suffixes[] = {
      "/proc/sys/net/ipv4/conf/%s",  "/proc/sys/net/ipv6/conf/%s",
      "/proc/sys/net/ipv4/neigh/%s", "/proc/sys/net/ipv6/neigh/%s",
      "/proc/net/dev_snmp6/%s",
  };
  size_t i;

  if (!ifname || !ifname[0])
    return;
  snprintf(path, sizeof(path), "/sys/class/net/%s", ifname);
  nomount_run_rule(path);
  for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
    snprintf(path, sizeof(path), suffixes[i], ifname);
    nomount_run_rule(path);
  }
}

void file_hiding_sync_interfaces(const struct vpnhide_vpn_ifindexes *vpns) {
  int i;
  bool was_susfs_active = susfs_mode_is_susfs_active(&file_hiding_mode);
  bool is_susfs_active;

  if (!vpns)
    return;
  susfs_refresh_enabled();
  is_susfs_active = susfs_mode_is_susfs_active(&file_hiding_mode);
  if (was_susfs_active && !is_susfs_active && susfs_cache_ready) {
    susfs_cache_clear_active(&susfs_cache);
    susfs_cooldown_until_ms = 0;
  }
  if (file_hiding_mode.use_nomount) {
    for (i = 0; i < vpns->count && i < MAX_ACTIVE_VPNS; i++)
      nomount_sync_interface(vpns->vpns[i].name);
    return;
  }
  susfs_sync_interfaces(vpns);
}
