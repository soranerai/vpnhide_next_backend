#ifndef VPNHIDE_SUSFS_CACHE_H
#define VPNHIDE_SUSFS_CACHE_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

struct susfs_active_entry {
  char path[PATH_MAX];
  dev_t dev;
  ino_t ino;
  uint64_t seen_gen;
  bool valid;
  bool lkm;
  bool loop_pending;
};

struct susfs_cache {
  struct susfs_active_entry *active;
  size_t active_cap;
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
                                    size_t active_cap) {
  memset(cache, 0, sizeof(*cache));
  cache->active = active_buf;
  cache->active_cap = active_cap;
  if (active_buf && active_cap > 0)
    memset(active_buf, 0, sizeof(*active_buf) * active_cap);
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

static inline void susfs_cache_mark_present(struct susfs_cache *cache,
                                            const char *path) {
  struct susfs_active_entry *entry = susfs_cache_find_active(cache, path);

  if (entry)
    entry->seen_gen = cache->sync_gen;
}

/* Never evict a tracked path: its kernel rule must be removed first. */
static inline void susfs_cache_upsert_active(struct susfs_cache *cache,
                                             const char *path, dev_t dev,
                                             ino_t ino) {
  struct susfs_active_entry *slot;
  size_t i, length;

  if (!cache || !cache->active || !path || !path[0])
    return;
  length = strlen(path);
  if (length >= sizeof(cache->active[0].path))
    return;
  slot = susfs_cache_find_active(cache, path);
  if (!slot) {
    for (i = 0; i < cache->active_cap; i++) {
      if (!cache->active[i].valid) {
        slot = &cache->active[i];
        break;
      }
    }
  }
  if (!slot)
    return;
  memcpy(slot->path, path, length + 1);
  slot->dev = dev;
  slot->ino = ino;
  slot->seen_gen = cache->sync_gen;
  slot->valid = true;
}

#endif /* VPNHIDE_SUSFS_CACHE_H */
