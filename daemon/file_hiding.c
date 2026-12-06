#include "daemon.h"
#include "susfs_cache.h"
#include "susfs_cli.h"
#include "susfs_history.h"

static void susfs_log_error(const char *format, ...);

/* LKM rules are reconciled directly; built-in SUSFS uses a boot-scoped
 * write-ahead journal to avoid registering a loop path twice. */
#define SUSFS_MAX_PATHS (MAX_ACTIVE_VPNS * 8)
#define SUSFS_MAX_SNAPSHOT_PATHS (MAX_ACTIVE_VPNS * 7)
#define SUSFS_RETRY_LOG_MS (60ULL * 1000ULL)
#define SUSFS_CMD_TIMEOUT_MS 2000ULL
#ifndef SUSFS_LOOP_JOURNAL
#define SUSFS_LOOP_JOURNAL "/data/adb/vpnhide_kmod/susfs_loop_history"
#endif
#ifndef SUSFS_BOOT_ID_FILE
#define SUSFS_BOOT_ID_FILE "/proc/sys/kernel/random/boot_id"
#endif

static struct susfs_active_entry susfs_active_slots[SUSFS_MAX_PATHS];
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
static unsigned long long susfs_lkm_io_retry_ms;
static unsigned long long susfs_lkm_add_retry_ms;
static unsigned long long susfs_loop_retry_ms;
static bool susfs_lkm_seen;
static bool susfs_lkm_node_valid;
static dev_t susfs_lkm_node_dev;
static ino_t susfs_lkm_node_ino;
static bool susfs_lkm_open_failed;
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
    susfs_cache_init(&susfs_cache, susfs_active_slots, SUSFS_MAX_PATHS);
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

/* Probe for the plain add command, and re-probe if the binary changes. */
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
    if (ksud_caps.has_add || ksud_caps.has_loop) {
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

  if (ksud_caps.has_add || ksud_caps.has_loop) {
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
susfs_exec_action(const char *tool, bool use_ksud, bool loop, const char *path) {
  char *argv[5];
  const char *subcmd;
  struct susfs_exec_result res;

  if (use_ksud) {
    subcmd = loop ? "add-sus-path-loop" : "add-sus-path";
    argv[0] = (char *)tool;
    argv[1] = (char *)"susfs";
    argv[2] = (char *)subcmd;
    argv[3] = (char *)path;
    argv[4] = NULL;
  } else {
    subcmd = loop ? "add_sus_path_loop" : "add_sus_path";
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

/* The guard LKM supports per-path deletion even when the path is gone. A
 * single write is required by the proc command interface. */
static int susfs_lkm_command(const char *verb, const char *path) {
  char command[PATH_MAX + 8];
  int fd, length, saved;
  ssize_t written;

  length = snprintf(command, sizeof(command), "%s %s\n", verb, path);
  susfs_lkm_open_failed = false;
  if (length < 0 || (size_t)length >= sizeof(command)) {
    errno = ENAMETOOLONG;
    return -1;
  }
  fd = open("/proc/susfs_path", O_WRONLY | O_CLOEXEC);
  if (fd < 0) {
    susfs_lkm_open_failed = true;
    return -1;
  }
  do {
    written = write(fd, command, (size_t)length);
  } while (written < 0 && errno == EINTR);
  saved = errno;
  close(fd);
  if (written != length) {
    errno = written < 0 ? saved : EIO;
    return -1;
  }
  return 0;
}

static bool susfs_lkm_available(void) {
  struct stat st;
  size_t i;

  if (susfs_stat_path("/proc/susfs_path", &st) < 0) {
    susfs_lkm_node_valid = false;
    return false;
  }
  if (!susfs_lkm_node_valid || st.st_dev != susfs_lkm_node_dev ||
      st.st_ino != susfs_lkm_node_ino) {
    for (i = 0; i < susfs_cache.active_cap; i++) {
      struct susfs_active_entry *entry = &susfs_cache.active[i];
      if (entry->valid) {
        entry->dev = 0;
        entry->ino = 0;
      }
    }
    susfs_lkm_io_retry_ms = 0;
    susfs_lkm_add_retry_ms = 0;
  }
  susfs_lkm_node_dev = st.st_dev;
  susfs_lkm_node_ino = st.st_ino;
  susfs_lkm_node_valid = true;
  susfs_lkm_seen = true;
  return true;
}

static void susfs_lkm_failed(const char *action, const char *path) {
  int error = errno;
  unsigned long long retry = daemon_get_time_ms() + SUSFS_RETRY_LOG_MS;

  susfs_log_error("cannot %s SUSFS rule for %s: %s", action, path,
                  strerror(error));
  if (!strcmp(action, "add") && error == ENOSPC)
    susfs_lkm_add_retry_ms = retry;
  else if (susfs_lkm_open_failed || error == EIO || error == ENODEV ||
           error == ENXIO || error == EPIPE || error == EROFS)
    susfs_lkm_io_retry_ms = retry;
}

static int susfs_read_boot_id(char *boot, size_t size) {
  FILE *fp = fopen(SUSFS_BOOT_ID_FILE, "r");
  if (!fp)
    return -1;
  if (!fgets(boot, (int)size, fp)) {
    fclose(fp);
    return -1;
  }
  fclose(fp);
  boot[strcspn(boot, "\r\n")] = '\0';
  if (!boot[0]) {
    errno = EINVAL;
    return -1;
  }
  return 0;
}

static void susfs_sync_interfaces(const struct vpnhide_vpn_ifindexes *vpns) {
  static char snapshot_paths[SUSFS_MAX_SNAPSHOT_PATHS][PATH_MAX];
  size_t snapshot_count = 0, i;
  int vpn_i;
  bool active = susfs_mode_is_susfs_active(&file_hiding_mode);
  bool lkm;
  bool guard_without_node;
  unsigned long long now;
  const char *tool = NULL;
  bool use_ksud = false, tool_resolved = false, skip_cli = false;
  bool has_plain_add = true, has_loop = true;

  susfs_ensure_cache_init();
  lkm = susfs_lkm_available();
  guard_without_node = !lkm && !susfs_lkm_seen &&
                       access("/sys/module/susfs_guard_lkm", F_OK) == 0;
  now = daemon_get_time_ms();
  susfs_cache_begin_sync(&susfs_cache);
  if (active) {
    for (vpn_i = 0; vpn_i < vpns->count && vpn_i < MAX_ACTIVE_VPNS; vpn_i++)
      susfs_collect_interface_paths(vpns->vpns[vpn_i].name, snapshot_paths,
                                    &snapshot_count, SUSFS_MAX_SNAPSHOT_PATHS);
  }
  for (i = 0; i < snapshot_count; i++)
    susfs_cache_mark_present(&susfs_cache, snapshot_paths[i]);

  /* Do not forget failed deletions: retry them on the next scan. */
  for (i = 0; i < susfs_cache.active_cap; i++) {
    struct susfs_active_entry *entry = &susfs_cache.active[i];
    struct stat st;
    bool missing;
    if (!entry->valid)
      continue;
    missing = entry->seen_gen != susfs_cache.sync_gen;
    if (!missing && susfs_stat_path(entry->path, &st) < 0)
      missing = errno == ENOENT || errno == ENOTDIR;
    if (!missing)
      continue;
    if (entry->lkm) {
      if (!lkm || now < susfs_lkm_io_retry_ms)
        continue;
      if (susfs_lkm_command("del", entry->path) < 0) {
        susfs_lkm_failed("delete", entry->path);
        continue;
      }
    }
    entry->valid = false;
  }

  for (i = 0; i < snapshot_count; i++) {
    const char *path = snapshot_paths[i];
    struct stat st, post_st;
    struct susfs_active_entry *existing;
    struct susfs_exec_result res;
    bool probe_failed = false;
    bool loop_pending = false;

    if (susfs_stat_path(path, &st) < 0)
      continue;
    existing = susfs_cache_find_active(&susfs_cache, path);
    if (existing && existing->lkm == lkm && existing->dev == st.st_dev &&
        existing->ino == st.st_ino &&
        (!existing->loop_pending || now < susfs_loop_retry_ms))
      continue;
    if (skip_cli)
      continue;
    if (!existing) {
      size_t slot;
      for (slot = 0; slot < susfs_cache.active_cap; slot++)
        if (!susfs_cache.active[slot].valid)
          break;
      if (slot == susfs_cache.active_cap) {
        susfs_log_error("SUSFS tracking cache is full; deferring %s", path);
        continue;
      }
    }

    if (lkm) {
      /* Retain cleanup ownership even when the first delete fails. */
      susfs_cache_upsert_active(&susfs_cache, path, 0, 0);
      existing = susfs_cache_find_active(&susfs_cache, path);
      existing->lkm = true;
      if (now < susfs_lkm_io_retry_ms || now < susfs_lkm_add_retry_ms)
        continue;
      /* Remove old identities and rules left by earlier daemon versions. */
      if (susfs_lkm_command("del", path) < 0) {
        susfs_lkm_failed("delete", path);
        continue;
      }
      if (susfs_lkm_command("add", path) < 0) {
        susfs_lkm_failed("add", path);
        continue;
      }
    } else {
      /* A previously observed LKM may return; do not lose its pending rules
       * or accidentally add through a different backend in the meantime. */
      if (susfs_lkm_seen)
        continue;
      if (!tool_resolved) {
        if (susfs_cooldown_until_ms &&
            daemon_get_time_ms() < susfs_cooldown_until_ms) {
          skip_cli = true;
          continue;
        }
        tool = susfs_find_tool();
        if (!tool) {
          tool = susfs_find_ksud_tool(&has_plain_add, &probe_failed);
          use_ksud = tool != NULL;
          has_loop = ksud_caps.has_loop;
        }
        tool_resolved = true;
        if (guard_without_node)
          has_loop = false;
        if (!tool) {
          if (!probe_failed)
            susfs_log_error("no SUSFS tool with path hiding support");
          susfs_cooldown_until_ms = daemon_get_time_ms() + SUSFS_RETRY_LOG_MS;
          skip_cli = true;
          continue;
        }
      }
      if (has_loop) {
        char boot[80];
        int reserved = -1;
        if (now < susfs_loop_retry_ms) {
          loop_pending = true;
          if (!has_plain_add)
            continue;
        } else if (susfs_read_boot_id(boot, sizeof(boot)) == 0)
          reserved = susfs_history_reserve(SUSFS_LOOP_JOURNAL, boot, path);
        if (reserved < 0 && !loop_pending) {
          susfs_log_error("cannot reserve SUSFS loop history for %s: %s", path,
                          strerror(errno));
          susfs_loop_retry_ms = daemon_get_time_ms() + SUSFS_RETRY_LOG_MS;
          loop_pending = true;
          if (!has_plain_add)
            continue;
        } else if (reserved > 0) {
          res = susfs_exec_action(tool, use_ksud, true, path);
          if (res.status != SUSFS_EXEC_OK) {
            /* A child may have registered the rule before failing. Only a
             * failed fork guarantees the kernel was never called. */
            if (res.status == SUSFS_EXEC_FORK_FAILED ||
                res.status == SUSFS_EXEC_EXEC_FAILED)
              (void)susfs_history_cancel(SUSFS_LOOP_JOURNAL, boot, path);
            if (susfs_exec_triggers_shared_cooldown(&res)) {
              susfs_cooldown_until_ms = daemon_get_time_ms() + SUSFS_RETRY_LOG_MS;
              skip_cli = true;
            }
          }
        }
      }
      if (has_plain_add && !skip_cli) {
        res = susfs_exec_action(tool, use_ksud, false, path);
        if (res.status != SUSFS_EXEC_OK) {
          if (susfs_exec_triggers_shared_cooldown(&res)) {
            susfs_cooldown_until_ms = daemon_get_time_ms() + SUSFS_RETRY_LOG_MS;
            skip_cli = true;
          }
          continue;
        }
      } else if (skip_cli || !has_loop) {
        continue;
      }
      susfs_cache_upsert_active(&susfs_cache, path, 0, 0);
      existing = susfs_cache_find_active(&susfs_cache, path);
      existing->lkm = false;
      existing->loop_pending = loop_pending;
    }
    susfs_cooldown_until_ms = 0;
    if (susfs_stat_path(path, &post_st) == 0 && post_st.st_dev == st.st_dev &&
        post_st.st_ino == st.st_ino)
      susfs_cache_upsert_active(&susfs_cache, path, st.st_dev, st.st_ino);
    else
      susfs_cache_upsert_active(&susfs_cache, path, 0, 0);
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

  if (!vpns)
    return;
  susfs_refresh_enabled();
  susfs_sync_interfaces(vpns);
  if (file_hiding_mode.use_nomount) {
    for (i = 0; i < vpns->count && i < MAX_ACTIVE_VPNS; i++)
      nomount_sync_interface(vpns->vpns[i].name);
    return;
  }
}
