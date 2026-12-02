#ifndef VPNHIDE_SUSFS_CACHE_H
#define VPNHIDE_SUSFS_CACHE_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#ifndef SUSFS_CACHE_DEFAULT_ACTIVE_CAP
#define SUSFS_CACHE_DEFAULT_ACTIVE_CAP 128
#endif

#ifndef SUSFS_CACHE_DEFAULT_LOOP_CAP
#define SUSFS_CACHE_DEFAULT_LOOP_CAP 512
#endif

enum susfs_action {
  SUSFS_ACTION_NONE = 0,
  SUSFS_ACTION_LOOP = 1,
  SUSFS_ACTION_ADD = 2,
};

struct susfs_active_entry {
  char path[PATH_MAX];
  dev_t dev;
  ino_t ino;
  uint64_t seen_gen;
  bool valid;
};

struct susfs_loop_entry {
  char *path;
};

struct susfs_cache {
  struct susfs_active_entry *active;
  size_t active_cap;
  size_t evict_cursor;

  struct susfs_loop_entry *loop_history;
  size_t loop_cap;

  uint64_t sync_gen;
};

struct susfs_file_hiding_mode {
  bool susfs_hook_enabled;
  bool use_nomount;
};

static inline bool
susfs_mode_is_susfs_active(const struct susfs_file_hiding_mode *mode) {
  return mode && mode->susfs_hook_enabled && !mode->use_nomount;
}

static inline void susfs_parse_config_buffer(
    const char *buffer, struct susfs_file_hiding_mode *mode) {
  const char *global;
  const char *apps;
  const char *nomount;
  const char *mask;
  char *end;
  unsigned long long value;

  if (!buffer)
    return;
  global = strstr(buffer, "\"globalConfig\"");
  if (!global)
    return;
  mode->use_nomount = false;
  apps = strstr(global, "\"apps\"");
  nomount = strstr(global, "\"useNoMountForFileHiding\"");
  if (nomount && (!apps || nomount < apps)) {
    nomount = strchr(nomount, ':');
    if (nomount) {
      while (*++nomount == ' ' || *nomount == '\t')
        ;
      mode->use_nomount = !strncmp(nomount, "true", 4);
    }
  }
  mask = strstr(global, "\"kernelHookMask\"");
  if (mask && (!apps || mask < apps)) {
    mask = strchr(mask, ':');
    if (mask) {
      value = strtoull(mask + 1, &end, 0);
      if (end != mask + 1)
        mode->susfs_hook_enabled = (value & (1ULL << 18)) != 0;
    }
  }
}

static inline void susfs_cache_init(struct susfs_cache *cache,
                                    struct susfs_active_entry *active_buf,
                                    size_t active_cap,
                                    struct susfs_loop_entry *loop_buf,
                                    size_t loop_cap) {
  memset(cache, 0, sizeof(*cache));
  cache->active = active_buf;
  cache->active_cap = active_cap;
  cache->loop_history = loop_buf;
  cache->loop_cap = loop_cap;
  if (active_buf && active_cap > 0)
    memset(active_buf, 0, sizeof(*active_buf) * active_cap);
  if (loop_buf && loop_cap > 0)
    memset(loop_buf, 0, sizeof(*loop_buf) * loop_cap);
}

static inline void susfs_cache_destroy(struct susfs_cache *cache) {
  size_t i;

  if (!cache)
    return;
  if (cache->loop_history) {
    for (i = 0; i < cache->loop_cap; i++) {
      free(cache->loop_history[i].path);
      cache->loop_history[i].path = NULL;
    }
  }
  if (cache->active) {
    for (i = 0; i < cache->active_cap; i++)
      cache->active[i].valid = false;
  }
  cache->sync_gen = 0;
  cache->evict_cursor = 0;
}

static inline void susfs_cache_begin_sync(struct susfs_cache *cache) {
  cache->sync_gen++;
  if (cache->sync_gen == 0)
    cache->sync_gen = 1;
}

static inline struct susfs_active_entry *
susfs_cache_find_active(struct susfs_cache *cache, const char *path) {
  size_t i;

  if (!cache || !cache->active || !path || !path[0])
    return NULL;
  for (i = 0; i < cache->active_cap; i++) {
    if (cache->active[i].valid && strcmp(cache->active[i].path, path) == 0)
      return &cache->active[i];
  }
  return NULL;
}

static inline bool susfs_cache_has_loop(const struct susfs_cache *cache,
                                        const char *path) {
  size_t i;

  if (!cache || !cache->loop_history || !path || !path[0])
    return false;
  for (i = 0; i < cache->loop_cap; i++) {
    if (cache->loop_history[i].path &&
        strcmp(cache->loop_history[i].path, path) == 0)
      return true;
  }
  return false;
}

/* Reserve a slot in loop_history before executing LOOP so a full table or OOM
 * never causes a successful LOOP to be forgotten and re-issued later. Existing
 * entries are never evicted. Returns reserved slot index or (size_t)-1. */
static inline size_t susfs_cache_reserve_loop_slot(struct susfs_cache *cache,
                                                   const char *path,
                                                   char **owned_copy) {
  size_t i;
  size_t free_idx = (size_t)-1;
  char *copy;

  if (owned_copy)
    *owned_copy = NULL;
  if (!cache || !cache->loop_history || cache->loop_cap == 0 || !path ||
      !path[0])
    return (size_t)-1;

  for (i = 0; i < cache->loop_cap; i++) {
    if (cache->loop_history[i].path) {
      if (strcmp(cache->loop_history[i].path, path) == 0)
        return i;
    } else if (free_idx == (size_t)-1) {
      free_idx = i;
    }
  }
  if (free_idx == (size_t)-1)
    return (size_t)-1;

  copy = strdup(path);
  if (!copy)
    return (size_t)-1;
  if (owned_copy)
    *owned_copy = copy;
  else
    free(copy);
  return free_idx;
}

static inline void susfs_cache_commit_reserved_loop(struct susfs_cache *cache,
                                                    size_t slot_idx,
                                                    char *owned_copy) {
  if (!owned_copy)
    return;
  if (!cache || !cache->loop_history || slot_idx >= cache->loop_cap ||
      cache->loop_history[slot_idx].path != NULL) {
    free(owned_copy);
    return;
  }
  cache->loop_history[slot_idx].path = owned_copy;
}

static inline bool susfs_cache_record_loop(struct susfs_cache *cache,
                                           const char *path) {
  char *copy = NULL;
  size_t slot = susfs_cache_reserve_loop_slot(cache, path, &copy);

  if (slot == (size_t)-1)
    return false;
  susfs_cache_commit_reserved_loop(cache, slot, copy);
  return true;
}

/* Mark an active entry as still referenced by the current snapshot. */
static inline void susfs_cache_mark_present(struct susfs_cache *cache,
                                            const char *path) {
  struct susfs_active_entry *entry = susfs_cache_find_active(cache, path);

  if (entry)
    entry->seen_gen = cache->sync_gen;
}

/* Sweep active entries whose paths are no longer present in this snapshot.
 * Loop history is deliberately retained so returning interfaces use plain add.
 */
static inline size_t susfs_cache_sweep_absent(struct susfs_cache *cache) {
  size_t i;
  size_t swept = 0;

  if (!cache || !cache->active)
    return 0;
  for (i = 0; i < cache->active_cap; i++) {
    if (cache->active[i].valid &&
        cache->active[i].seen_gen != cache->sync_gen) {
      cache->active[i].valid = false;
      swept++;
    }
  }
  return swept;
}

/* Clear active identity cache on SUSFS disable/backend switch while preserving
 * loop history so re-enabling SUSFS refreshes via plain add. */
static inline void susfs_cache_clear_active(struct susfs_cache *cache) {
  size_t i;

  if (!cache || !cache->active)
    return;
  for (i = 0; i < cache->active_cap; i++)
    cache->active[i].valid = false;
}

static inline void susfs_cache_forget_active(struct susfs_cache *cache,
                                             const char *path) {
  size_t i;

  if (!cache || !cache->active || !path || !path[0])
    return;
  for (i = 0; i < cache->active_cap; i++) {
    if (cache->active[i].valid && strcmp(cache->active[i].path, path) == 0)
      cache->active[i].valid = false;
  }
}

static inline enum susfs_action susfs_cache_decide(struct susfs_cache *cache,
                                                   const char *path, dev_t dev,
                                                   ino_t ino,
                                                   bool has_plain_add) {
  struct susfs_active_entry *entry;

  if (!cache || !path || !path[0])
    return SUSFS_ACTION_NONE;

  entry = susfs_cache_find_active(cache, path);
  if (entry) {
    entry->seen_gen = cache->sync_gen;
    if (entry->dev == dev && entry->ino == ino)
      return SUSFS_ACTION_NONE;
  }

  if (susfs_cache_has_loop(cache, path))
    return has_plain_add ? SUSFS_ACTION_ADD : SUSFS_ACTION_NONE;

  return SUSFS_ACTION_LOOP;
}

static inline void susfs_cache_upsert_active(struct susfs_cache *cache,
                                             const char *path, dev_t dev,
                                             ino_t ino) {
  size_t i;
  size_t free_idx = (size_t)-1;
  size_t victim = 0;
  size_t path_len;
  struct susfs_active_entry *slot;

  if (!cache || !cache->active || cache->active_cap == 0 || !path || !path[0])
    return;

  path_len = strlen(path);
  if (path_len >= sizeof(cache->active[0].path))
    path_len = sizeof(cache->active[0].path) - 1;

  for (i = 0; i < cache->active_cap; i++) {
    if (cache->active[i].valid) {
      if (strcmp(cache->active[i].path, path) == 0) {
        cache->active[i].dev = dev;
        cache->active[i].ino = ino;
        cache->active[i].seen_gen = cache->sync_gen;
        return;
      }
    } else if (free_idx == (size_t)-1) {
      free_idx = i;
    }
  }

  if (free_idx != (size_t)-1) {
    slot = &cache->active[free_idx];
  } else {
    size_t start = cache->evict_cursor % cache->active_cap;
    victim = start;
    for (i = 1; i < cache->active_cap; i++) {
      size_t idx = (start + i) % cache->active_cap;
      if (cache->active[idx].seen_gen < cache->active[victim].seen_gen)
        victim = idx;
    }
    cache->evict_cursor = (victim + 1) % cache->active_cap;
    slot = &cache->active[victim];
  }

  slot->valid = true;
  slot->dev = dev;
  slot->ino = ino;
  slot->seen_gen = cache->sync_gen;
  memcpy(slot->path, path, path_len);
  slot->path[path_len] = '\0';
}

static inline void susfs_cache_commit(struct susfs_cache *cache,
                                      const char *path, dev_t dev, ino_t ino,
                                      enum susfs_action action,
                                      bool identity_stable) {
  if (action == SUSFS_ACTION_LOOP)
    (void)susfs_cache_record_loop(cache, path);
  if (identity_stable)
    susfs_cache_upsert_active(cache, path, dev, ino);
  else
    susfs_cache_forget_active(cache, path);
}

static inline size_t susfs_cache_active_count(const struct susfs_cache *cache) {
  size_t i;
  size_t count = 0;

  if (!cache || !cache->active)
    return 0;
  for (i = 0; i < cache->active_cap; i++) {
    if (cache->active[i].valid)
      count++;
  }
  return count;
}

static inline size_t susfs_cache_loop_count(const struct susfs_cache *cache) {
  size_t i;
  size_t count = 0;

  if (!cache || !cache->loop_history)
    return 0;
  for (i = 0; i < cache->loop_cap; i++) {
    if (cache->loop_history[i].path)
      count++;
  }
  return count;
}

#endif /* VPNHIDE_SUSFS_CACHE_H */
