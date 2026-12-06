#ifndef VPNHIDE_SUSFS_CLI_H
#define VPNHIDE_SUSFS_CLI_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum susfs_exec_status {
  SUSFS_EXEC_OK = 0,
  SUSFS_EXEC_FORK_FAILED = -1,
  SUSFS_EXEC_TIMEOUT = -2,
  SUSFS_EXEC_WAIT_FAILED = -3,
  SUSFS_EXEC_NONZERO = -4,
  SUSFS_EXEC_SIGNALED = -5,
  SUSFS_EXEC_PIPE_FAILED = -6,
  SUSFS_EXEC_EXEC_FAILED = -7,
};

struct susfs_exec_result {
  enum susfs_exec_status status;
  int exit_code;
  int term_signal;
  int err_no;
  bool truncated;
};

struct susfs_ksud_caps {
  bool checked;
  bool has_add;
  bool has_loop;
  dev_t dev;
  ino_t ino;
  time_t mtime_sec;
};

static inline bool susfs_ksud_caps_match_stat(const struct susfs_ksud_caps *caps,
                                              const struct stat *st) {
  return caps && st && caps->checked && caps->dev == st->st_dev &&
         caps->ino == st->st_ino && caps->mtime_sec == st->st_mtime;
}

static inline bool susfs_exec_triggers_shared_cooldown(
    const struct susfs_exec_result *res) {
  if (!res)
    return false;
  if (res->status == SUSFS_EXEC_TIMEOUT ||
      res->status == SUSFS_EXEC_FORK_FAILED ||
      res->status == SUSFS_EXEC_WAIT_FAILED ||
      res->status == SUSFS_EXEC_PIPE_FAILED ||
      res->status == SUSFS_EXEC_EXEC_FAILED)
    return true;
  if (res->status == SUSFS_EXEC_NONZERO &&
      (res->exit_code == ENOSPC || res->exit_code == 127))
    return true;
  return false;
}

static inline unsigned long long susfs_monotonic_ms(void) {
  struct timespec ts;

  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return 0;
  return (unsigned long long)ts.tv_sec * 1000ULL +
         (unsigned long long)ts.tv_nsec / 1000000ULL;
}

static inline bool susfs_token_char(unsigned char c) {
  return isalnum(c) || c == '-' || c == '_';
}

/* Match a CLI subcommand as a complete token so "add-sus-path" does not
 * falsely match "add-sus-path-loop". */
static inline bool susfs_help_has_command(const char *output, const char *cmd) {
  size_t cmd_len;
  const char *p;

  if (!output || !cmd || !cmd[0])
    return false;
  cmd_len = strlen(cmd);
  p = output;
  while ((p = strstr(p, cmd)) != NULL) {
    bool left_ok = (p == output) || !susfs_token_char((unsigned char)p[-1]);
    bool right_ok =
        (p[cmd_len] == '\0') || !susfs_token_char((unsigned char)p[cmd_len]);
    if (left_ok && right_ok)
      return true;
    p += cmd_len;
  }
  return false;
}

static inline void susfs_parse_ksud_help(const char *output,
                                         struct susfs_ksud_caps *caps) {
  if (!caps)
    return;
  caps->has_add = susfs_help_has_command(output, "add-sus-path");
  caps->has_loop = susfs_help_has_command(output, "add-sus-path-loop");
}

/* Execute argv[0] with optional non-blocking stdout/stderr capture and a single
 * monotonic deadline. Reaps the child exactly once on every path. */
static inline struct susfs_exec_result
susfs_run_argv(char *const argv[], char *out_buf, size_t out_size,
               unsigned long long timeout_ms) {
  struct susfs_exec_result res;
  int pipefd[2] = {-1, -1};
  int execfd[2] = {-1, -1};
  bool capture = (out_buf != NULL && out_size > 0);
  pid_t pid;
  unsigned long long deadline;
  size_t used = 0;
  int status = 0;
  bool reaped = false;
  bool timed_out = false;
  bool saw_eof = false;

  memset(&res, 0, sizeof(res));
  if (pipe(execfd) < 0) {
    res.status = SUSFS_EXEC_PIPE_FAILED;
    res.err_no = errno;
    return res;
  }
  if (fcntl(execfd[1], F_SETFD, FD_CLOEXEC) < 0 ||
      fcntl(execfd[0], F_SETFL, O_NONBLOCK) < 0) {
    res.status = SUSFS_EXEC_PIPE_FAILED;
    res.err_no = errno;
    close(execfd[0]);
    close(execfd[1]);
    return res;
  }
  if (capture) {
    out_buf[0] = '\0';
    if (pipe(pipefd) < 0) {
      res.status = SUSFS_EXEC_PIPE_FAILED;
      res.err_no = errno;
      close(execfd[0]);
      close(execfd[1]);
      return res;
    }
    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags < 0 || fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK) < 0) {
      res.status = SUSFS_EXEC_PIPE_FAILED;
      res.err_no = errno;
      close(pipefd[0]);
      close(pipefd[1]);
      close(execfd[0]);
      close(execfd[1]);
      return res;
    }
  }

  pid = fork();
  if (pid < 0) {
    res.status = SUSFS_EXEC_FORK_FAILED;
    res.err_no = errno;
    close(execfd[0]);
    close(execfd[1]);
    if (capture) {
      close(pipefd[0]);
      close(pipefd[1]);
    }
    return res;
  }

  if (pid == 0) {
    close(execfd[0]);
    if (capture) {
      close(pipefd[0]);
      dup2(pipefd[1], STDOUT_FILENO);
      dup2(pipefd[1], STDERR_FILENO);
      close(pipefd[1]);
    }
    execv(argv[0], argv);
    int exec_errno = errno;
    ssize_t written;
    do {
      written = write(execfd[1], &exec_errno, sizeof(exec_errno));
    } while (written < 0 && errno == EINTR);
    _exit(127);
  }

  close(execfd[1]);

  if (capture)
    close(pipefd[1]);

  deadline = susfs_monotonic_ms() + timeout_ms;
  for (;;) {
    unsigned long long now = susfs_monotonic_ms();
    int remaining = now >= deadline ? 0 : (int)(deadline - now);

    if (capture && pipefd[0] >= 0) {
      struct pollfd pfd;
      int wait_ms = remaining > 20 ? 20 : remaining;

      pfd.fd = pipefd[0];
      pfd.events = POLLIN | POLLHUP | POLLERR;
      pfd.revents = 0;
      if (poll(&pfd, 1, wait_ms) > 0 &&
          (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
        for (;;) {
          char discard[256];
          ssize_t n;

          if (susfs_monotonic_ms() >= deadline)
            break;
          if (used + 1 < out_size) {
            n = read(pipefd[0], out_buf + used, out_size - 1 - used);
            if (n > 0) {
              used += (size_t)n;
              continue;
            }
          } else {
            n = read(pipefd[0], discard, sizeof(discard));
            if (n > 0) {
              res.truncated = true;
              continue;
            }
          }
          if (n == 0) {
            saw_eof = true;
            close(pipefd[0]);
            pipefd[0] = -1;
            break;
          }
          if (errno == EINTR)
            continue;
          if (errno == EAGAIN || errno == EWOULDBLOCK)
            break;
          close(pipefd[0]);
          pipefd[0] = -1;
          break;
        }
      }
    }

    pid_t waited = waitpid(pid, &status, WNOHANG);
    if (waited == pid) {
      reaped = true;
      break;
    }
    if (waited < 0) {
      if (errno == EINTR)
        continue;
      res.status = SUSFS_EXEC_WAIT_FAILED;
      res.err_no = errno;
      break;
    }

    if (susfs_monotonic_ms() >= deadline) {
      timed_out = true;
      kill(pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
      reaped = true;
      break;
    }

    if (!capture || pipefd[0] < 0)
      usleep(10000);
  }

  /* Drain any remaining bytes buffered in the pipe after normal exit. */
  if (capture && pipefd[0] >= 0) {
    if (!timed_out) {
      for (;;) {
        char discard[256];
        ssize_t n;

        if (susfs_monotonic_ms() >= deadline)
          break;
        if (used + 1 < out_size) {
          n = read(pipefd[0], out_buf + used, out_size - 1 - used);
          if (n > 0) {
            used += (size_t)n;
            continue;
          }
        } else {
          n = read(pipefd[0], discard, sizeof(discard));
          if (n > 0) {
            res.truncated = true;
            continue;
          }
        }
        if (n == 0) {
          saw_eof = true;
          break;
        }
        if (n < 0 && errno == EINTR)
          continue;
        break;
      }
    }
    close(pipefd[0]);
    pipefd[0] = -1;
  }

  if (capture) {
    out_buf[used] = '\0';
    if (!timed_out && !saw_eof)
      res.truncated = true;
  }

  {
    int exec_errno;
    ssize_t n;
    do {
      n = read(execfd[0], &exec_errno, sizeof(exec_errno));
    } while (n < 0 && errno == EINTR);
    close(execfd[0]);
    if (n == sizeof(exec_errno)) {
      res.status = SUSFS_EXEC_EXEC_FAILED;
      res.err_no = exec_errno;
      return res;
    }
  }
  if (timed_out) {
    res.status = SUSFS_EXEC_TIMEOUT;
    return res;
  }
  if (!reaped)
    return res;

  if (WIFEXITED(status)) {
    res.exit_code = WEXITSTATUS(status);
    res.status = res.exit_code == 0 ? SUSFS_EXEC_OK : SUSFS_EXEC_NONZERO;
  } else if (WIFSIGNALED(status)) {
    res.term_signal = WTERMSIG(status);
    res.status = SUSFS_EXEC_SIGNALED;
  } else {
    res.status = SUSFS_EXEC_NONZERO;
    res.exit_code = -1;
  }
  return res;
}

#endif /* VPNHIDE_SUSFS_CLI_H */
