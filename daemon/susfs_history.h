#ifndef VPNHIDE_SUSFS_HISTORY_H
#define VPNHIDE_SUSFS_HISTORY_H

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#ifndef SUSFS_HISTORY_MAX_LOOPS
#define SUSFS_HISTORY_MAX_LOOPS 512
#endif

/* The write-ahead journal is scoped by boot ID. A '+' is durable before the
 * kernel command starts; '-' cancels a definite failure. An interrupted or
 * ambiguous invocation stays reserved so a restart cannot append it twice. */
static inline int susfs_history_reserve(const char *file, const char *boot,
                                        const char *path) {
  char line[PATH_MAX + 128], prefix[128];
  FILE *fp;
  bool found = false;
  bool old_partial = false;
  size_t active = 0;
  int prefix_len;

  if (!file || !boot || !path || !boot[0] || path[0] != '/' ||
      strchr(boot, ' ') || strchr(boot, '\n') || strchr(path, '\n')) {
    errno = EINVAL;
    return -1;
  }
  prefix_len = snprintf(prefix, sizeof(prefix), "%s ", boot);
  if (prefix_len < 0 || (size_t)prefix_len >= sizeof(prefix)) {
    errno = EINVAL;
    return -1;
  }
  fp = fopen(file, "a+");
  if (!fp)
    return -1;
  rewind(fp);
  while (fgets(line, sizeof(line), fp)) {
    size_t len = strlen(line);
    if (!len || line[len - 1] != '\n') {
      /* An incomplete record for this boot could have preceded a successful
       * kernel call. Older boots cannot affect the current kernel state. */
      if (!len || !strncmp(line, prefix, (size_t)prefix_len) ||
          (len < (size_t)prefix_len && !strncmp(line, prefix, len))) {
        fclose(fp);
        errno = EINVAL;
        return -1;
      }
      old_partial = true;
      break;
    }
    line[len - 1] = '\0';
    if (!strncmp(line, prefix, (size_t)prefix_len)) {
      char state = line[prefix_len];
      if ((state != '+' && state != '-') || line[prefix_len + 1] != ' ' ||
          line[prefix_len + 2] != '/') {
        fclose(fp);
        errno = EINVAL;
        return -1;
      }
      if (state == '+')
        active++;
      else if (active > 0)
        active--;
      if (!strcmp(line + prefix_len + 2, path))
        found = state == '+';
    }
  }
  if (ferror(fp)) {
    fclose(fp);
    return -1;
  }
  if (found) {
    fclose(fp);
    return 0;
  }
  if (active >= SUSFS_HISTORY_MAX_LOOPS) {
    fclose(fp);
    errno = ENOSPC;
    return -1;
  }
  if (old_partial && fputc('\n', fp) == EOF) {
    int saved = errno;
    fclose(fp);
    errno = saved;
    return -1;
  }
  if (fprintf(fp, "%s + %s\n", boot, path) < 0 || fflush(fp) ||
      fsync(fileno(fp))) {
    int saved = errno;
    fclose(fp);
    errno = saved;
    return -1;
  }
  if (fclose(fp))
    return -1;
  {
    char directory[PATH_MAX];
    char *slash;
    int dirfd, rc, saved;
    if (strlen(file) >= sizeof(directory)) {
      errno = ENAMETOOLONG;
      return -1;
    }
    strcpy(directory, file);
    slash = strrchr(directory, '/');
    if (!slash) {
      errno = EINVAL;
      return -1;
    }
    if (slash == directory)
      slash[1] = '\0';
    else
      *slash = '\0';
    dirfd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0)
      return -1;
    rc = fsync(dirfd);
    saved = errno;
    close(dirfd);
    if (rc < 0) {
      errno = saved;
      return -1;
    }
  }
  return 1;
}

static inline int susfs_history_cancel(const char *file, const char *boot,
                                       const char *path) {
  FILE *fp = fopen(file, "a");
  if (!fp)
    return -1;
  if (fprintf(fp, "%s - %s\n", boot, path) < 0 || fflush(fp) ||
      fsync(fileno(fp))) {
    int saved = errno;
    fclose(fp);
    errno = saved;
    return -1;
  }
  return fclose(fp);
}

#endif
