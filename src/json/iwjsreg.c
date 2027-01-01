#include "iwlog.h"
#include "iwjsreg.h"
#include "iwrefs.h"
#include "iwutils.h"
#include "iwpool.h"
#include "iwjson.h"
#include "iwconv.h"
#include "platform/iwp.h"

#include <pthread.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>

#ifdef _WIN32
#include <io.h>
#define fdatasync _commit
#elif defined(__APPLE__)
#define fdatasync fsync
#endif

struct iwjsreg {
  struct iwpool    *pool;
  struct jbl_node  *root;
  const char       *path;
  const char       *path_tmp;
  pthread_rwlock_t *rwl;
  pthread_rwlock_t  _rwl;
  struct iwref_holder ref;
  iwrc     (*rlock_fn)(void*);
  iwrc     (*wlock_fn)(void*);
  iwrc     (*unlock_fn)(void*);
  void    *fn_data;
  unsigned flags;
  bool     dirty;
};

static iwrc _rlock(void *d) {
  struct iwjsreg *reg = d;
  int rci = pthread_rwlock_rdlock(reg->rwl);
  if (rci) {
    return iwrc_set_errno(IW_ERROR_THREADING_ERRNO, rci);
  }
  return 0;
}

static iwrc _wlock(void *d) {
  struct iwjsreg *reg = d;
  int rci = pthread_rwlock_wrlock(reg->rwl);
  if (rci) {
    return iwrc_set_errno(IW_ERROR_THREADING_ERRNO, rci);
  }
  return 0;
}

static iwrc _unlock(void *d) {
  struct iwjsreg *reg = d;
  int rci = pthread_rwlock_unlock(reg->rwl);
  if (rci) {
    return iwrc_set_errno(IW_ERROR_THREADING_ERRNO, rci);
  }
  return 0;
}

static iwrc _destroy_visitor(int lvl, struct jbl_node *n) {
  if (n->key) {
    free((void*) n->key);
  }
  if (n->type == JBV_STR) {
    free((void*) n->vptr);
  }
  free(n);
  return 0;
}

// Release the value payload held by a node turning it into a "blank" node.
// Container nodes (object/array) are destroyed recursively.
static void _node_value_clear(struct jbl_node *n) {
  switch (n->type) {
    case JBV_STR:
      free((void*) n->vptr);
      break;
    case JBV_OBJECT:
    case JBV_ARRAY: {
      struct jbl_node *next = 0;
      for (struct jbl_node *c = n->child; c; c = next) {
        next = c->next;
        jbn_visit2(c, 0, _destroy_visitor);
      }
      break;
    }
    default:
      break;
  }
  n->child = 0;
  n->vptr = 0;
  n->vsize = 0;
}

static void _destroy(void *op) {
  struct iwjsreg *reg = op;
  if (reg->root) {
    jbn_visit2(reg->root, 0, _destroy_visitor);
  }
  if (reg->rwl == &reg->_rwl) {
    pthread_rwlock_destroy(reg->rwl);
  }
  iwpool_destroy(reg->pool);
}

static iwrc _load(struct iwjsreg *reg) {
  iwrc rc = 0;
  struct jbl *jbl = 0;
  size_t flen = 0;
  char *fbuf = iwu_file_read_as_buf_len(reg->path, &flen);
  if (!fbuf) {
    return IW_ERROR_NOT_EXISTS;
  }
  if (reg->flags & IWJSREG_FORMAT_BINARY) {
    RCC(rc, finish, jbl_create_from_buf(&jbl, fbuf, flen, true));
    RCC(rc, finish, jbl_to_node(jbl, &reg->root, true, 0));
  } else {
    RCC(rc, finish, jbn_from_json(fbuf, &reg->root, 0));
  }

finish:
  jbl_destroy(&jbl);
  free(fbuf);
  return rc;
}

iwrc iwjsreg_open(struct iwjsreg_spec *spec, struct iwjsreg **out) {
  iwrc rc = 0;
  if (!spec || !spec->path || !out) {
    return IW_ERROR_INVALID_ARGS;
  }
  struct iwpool *pool;
  struct iwjsreg *reg = 0;

  RCB(finish, pool = iwpool_create_empty());
  RCB(finish, reg = iwpool_calloc(sizeof(*reg), pool));
  reg->pool = pool;
  iwref_init(&reg->ref, reg, _destroy);
  reg->flags = spec->flags;

  if (spec->wlock_fn && spec->rlock_fn && spec->unlock_fn) {
    reg->wlock_fn = spec->wlock_fn;
    reg->rlock_fn = spec->rlock_fn;
    reg->unlock_fn = spec->unlock_fn;
    reg->fn_data = spec->fn_data;
  } else {
    if (spec->rwl) {
      reg->rwl = spec->rwl;
    } else {
      RCN(finish, pthread_rwlock_init(&reg->_rwl, 0));
      reg->rwl = &reg->_rwl;
    }
    reg->wlock_fn = _wlock;
    reg->rlock_fn = _rlock;
    reg->unlock_fn = _unlock;
    reg->fn_data = reg;
  }

  RCB(finish, reg->path = iwpool_strdup2(pool, spec->path));
  RCB(finish, reg->path_tmp = iwpool_printf(pool, "%s.tmp", spec->path));

  rc = _load(reg);
  if (rc) {
    if (rc != IW_ERROR_NOT_EXISTS) {
      goto finish;
    }
    rc = 0;
    RCC(rc, finish, jbn_from_json("{}", &reg->root, 0));
  }

finish:
  if (rc) {
    if (reg) {
      iwref_unref(&reg->ref);
    } else {
      iwpool_destroy(pool);
    }
  } else {
    *out = reg;
  }
  return rc;
}

// Flush the directory entry produced by the atomic rename.
static iwrc _sync_dir(const char *path) {
#ifdef _WIN32
  (void) path;
  return 0; // Directory fsync() is not supported on Windows
#else
  char *dir = strdup(path);
  if (!dir) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  char *sep = strrchr(dir, '/');
  if (sep) {
    if (sep == dir) {
      sep[1] = '\0'; // Root directory "/"
    } else {
      *sep = '\0';
    }
  } else {
    dir[0] = '.';
    dir[1] = '\0';
  }

  iwrc rc = 0;
#ifdef O_DIRECTORY
  int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
#else
  int fd = open(dir, O_RDONLY | O_CLOEXEC);
#endif
  if (fd < 0) {
    int err = errno;
    // A write-only directory (e.g. mode 0300) cannot be opened for reading;
    // degrade to the previous best-effort behavior instead of failing the write.
    if ((err != EACCES) && (err != EPERM)) {
      rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, err);
    }
  } else {
    if (fsync(fd) != 0) {
      int err = errno;
      bool unsupported = (err == EINVAL);
#ifdef ENOTSUP
      unsupported = unsupported || (err == ENOTSUP);
#endif
#ifdef EOPNOTSUPP
      unsupported = unsupported || (err == EOPNOTSUPP);
#endif
      if (!unsupported) {
        rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, err);
      }
    }
    close(fd);
  }
  free(dir);
  return rc;
#endif
}

/** Rejects modifications of a read-only registry. */
#define _IWJSREG_CHECK_WRITABLE(reg_) do {        \
          if ((reg_)->flags & IWJSREG_READONLY) { \
            return IW_ERROR_READONLY;             \
          }                                       \
} while (0)

struct _serialize_ctx {
  FILE *file;
  iwrc *rcp;
};

static bool _file_serialize_consumer(const uint8_t *buf, size_t bufsz, void *op) {
  struct _serialize_ctx *ctx = op;
  if (!buf && !bufsz) {
    *ctx->rcp = 0;
    return true;
  }
  if (fwrite(buf, bufsz, 1, ctx->file) != 1) {
    *ctx->rcp = IW_ERROR_IO;
    return false;
  }
  return true;
}

iwrc iwjsreg_sync(struct iwjsreg *reg) {
  if (!reg) {
    return IW_ERROR_INVALID_ARGS;
  }
  if (!reg->root || (reg->flags & IWJSREG_READONLY)) {
    return 0;
  }

  iwrc rc = 0;
  struct jbl *jbl = 0;
  FILE *file = 0;

  RCRET(reg->wlock_fn(reg->fn_data));
  iwref_ref(&reg->ref);

  if (!reg->dirty) {
    rc = reg->unlock_fn(reg->fn_data);
    iwref_unref(&reg->ref);
    return rc;
  }

  file = fopen(reg->path_tmp, (reg->flags & IWJSREG_FORMAT_BINARY) ? "wb" : "w");
  if (!file) {
    rc = iwrc_set_errno(IW_ERROR_ERRNO, errno);
    goto finish;
  }

  if (reg->flags & IWJSREG_FORMAT_BINARY) {
    RCC(rc, finish, jbl_from_node(&jbl, reg->root));
    jbl_serialize(jbl, _file_serialize_consumer, &(struct _serialize_ctx) { .file = file, .rcp = &rc });
    RCGO(rc, finish);
  } else {
    RCC(rc, finish, jbn_as_json(reg->root, jbl_fstream_json_printer, file, JBL_PRINT_PRETTY_INDENT2));
  }

  RCN(finish, fflush(file));
  RCN(finish, fdatasync(fileno(file)));

  { // Do not leave a dangling FILE* behind: on fclose() failure it must not be closed twice
    FILE *f = file;
    file = 0;
    RCN(finish, fclose(f));
  }
  RCC(rc, finish, iwp_rename_file(reg->path_tmp, reg->path));
  (void) _sync_dir(reg->path);
  reg->dirty = false;

finish:
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  iwref_unref(&reg->ref);

  if (jbl) {
    jbl_destroy(&jbl);
  }
  if (file) {
    fclose(file);
  }
  if (rc) {
    iwlog_ecode_error3(rc);
  }
  return rc;
}

iwrc iwjsreg_close(struct iwjsreg **regp) {
  iwrc rc = 0;
  if (!regp || !*regp) {
    return IW_ERROR_INVALID_ARGS;
  }
  struct iwjsreg *reg = *regp;
  *regp = 0;
  if (!(reg->flags & IWJSREG_READONLY)) {
    IWRC(iwjsreg_sync(reg), rc);
  }
  iwref_unref(&reg->ref);
  return rc;
}

iwrc iwjsreg_remove(struct iwjsreg *reg, const char *key) {
  iwrc rc = 0;
  if (!reg || !reg->root || !key) {
    return IW_ERROR_INVALID_ARGS;
  }
  _IWJSREG_CHECK_WRITABLE(reg);
  RCRET(reg->wlock_fn(reg->fn_data));
  for (struct jbl_node *n = reg->root->child; n; n = n->next) {
    if (n->key && strcmp(n->key, key) == 0) {
      jbn_remove_item(reg->root, n);
      jbn_visit2(n, 0, _destroy_visitor);
      reg->dirty = true;
      break;
    }
  }
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  if (!rc && (reg->flags & IWJSREG_AUTOSYNC)) {
    rc = iwjsreg_sync(reg);
  }
  return rc;
}

iwrc iwjsreg_set_str(struct iwjsreg *reg, const char *key, const char *value) {
  iwrc rc = 0;
  if (!reg || !reg->root || !key || !value) {
    return IW_ERROR_INVALID_ARGS;
  }
  _IWJSREG_CHECK_WRITABLE(reg);
  struct jbl_node *nn = 0;
  char *nkey = 0, *nvalue = 0;
  bool nn_alloc = false;

  RCRET(reg->wlock_fn(reg->fn_data));
  for (struct jbl_node *n = reg->root->child; n; n = n->next) {
    if (n->key && strcmp(n->key, key) == 0) {
      nn = n;
      break;
    }
  }
  if (!nn) {
    RCB(finish, nn = calloc(1, sizeof(*nn)));
    nn_alloc = true;
    nn->type = JBV_STR;
    RCB(finish, nkey = strdup(key));
    RCB(finish, nvalue = strdup(value));
  } else {
    RCB(finish, nvalue = strdup(value));
    _node_value_clear(nn);
    nn->type = JBV_STR;
  }
  reg->dirty = true;

finish:
  if (rc) {
    free(nkey);
    free(nvalue);
  } else {
    nn->vptr = nvalue;
    nn->vsize = strlen(nn->vptr);
    if (nkey) {
      nn->key = nkey;
      nn->klidx = strlen(nn->key);
      jbn_add_item(reg->root, nn);
    }
  }
  if (nn_alloc && !nn->parent) {
    free(nn);
  }

  IWRC(reg->unlock_fn(reg->fn_data), rc);
  if (!rc && (reg->flags & IWJSREG_AUTOSYNC)) {
    rc = iwjsreg_sync(reg);
  }
  return rc;
}

iwrc iwjsreg_merge(struct iwjsreg *reg, const char *path, struct jbl_node *json) {
  iwrc rc = 0;
  if (!reg || !json) {
    return IW_ERROR_INVALID_ARGS;
  }
  _IWJSREG_CHECK_WRITABLE(reg);
  RCRET(reg->wlock_fn(reg->fn_data));
  rc = jbn_merge_patch_path(reg->root, path, json, 0);
  if (!rc) {
    reg->dirty = true;
  }
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  if (!rc && (reg->flags & IWJSREG_AUTOSYNC)) {
    rc = iwjsreg_sync(reg);
  }
  return rc;
}

iwrc iwjsreg_merge_str(struct iwjsreg *reg, const char *path, const char *value, int len) {
  if (!value) {
    return IW_ERROR_INVALID_ARGS;
  }
  struct jbl_node n = { .type = JBV_STR, .vptr = value, .vsize = len > -1 ? len : (int) strlen(value) };
  return iwjsreg_merge(reg, path, &n);
}

iwrc iwjsreg_merge_i64(struct iwjsreg *reg, const char *path, int64_t value) {
  struct jbl_node n = { .type = JBV_I64, .vi64 = value };
  return iwjsreg_merge(reg, path, &n);
}

iwrc iwjsreg_merge_f64(struct iwjsreg *reg, const char *path, double value) {
  struct jbl_node n = { .type = JBV_F64, .vf64 = value };
  return iwjsreg_merge(reg, path, &n);
}

iwrc iwjsreg_merge_bool(struct iwjsreg *reg, const char *path, bool value) {
  struct jbl_node n = { .type = JBV_BOOL, .vbool = value };
  return iwjsreg_merge(reg, path, &n);
}

iwrc iwjsreg_merge_remove(struct iwjsreg *reg, const char *path) {
  struct jbl_node n = { .type = JBV_NULL };
  return iwjsreg_merge(reg, path, &n);
}

iwrc iwjsreg_replace(struct iwjsreg *reg, const char *path, struct jbl_node *json) {
  iwrc rc = 0;
  struct jbl_node *n;
  if (!reg || !json) {
    return IW_ERROR_INVALID_ARGS;
  }
  _IWJSREG_CHECK_WRITABLE(reg);
  RCRET(reg->wlock_fn(reg->fn_data));

  // Remove subtree
  rc = jbn_at(reg->root, path, &n);
  if (rc == 0) {
    struct jbl_node *p = n->parent;
    if (n != reg->root) {
      jbn_remove_item(p, n);
      jbn_visit2(n, 0, _destroy_visitor);
    } else { // Remove the whole tree keeping the reg->root
      struct jbl_node *child = reg->root->child;
      while (child) {
        struct jbl_node *next = child->next;
        jbn_visit2(child, 0, _destroy_visitor);
        child = next;
      }
      reg->root->child = 0;
    }
  } else if (rc == JBL_ERROR_PATH_NOTFOUND) {
    rc = 0;
  } else {
    goto finish;
  }

  // Perform insertion
  RCC(rc, finish, jbn_merge_patch_path(reg->root, path, json, 0));
  reg->dirty = true;

finish:
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  if (!rc && (reg->flags & IWJSREG_AUTOSYNC)) {
    rc = iwjsreg_sync(reg);
  }
  return rc;
}

iwrc iwjsreg_at_i64(struct iwjsreg *reg, const char *path, int64_t *out) {
  iwrc rc = 0;
  struct jbl_node *n;

  RCRET(reg->rlock_fn(reg->fn_data));
  RCC(rc, finish, jbn_at(reg->root, path, &n));

  switch (n->type) {
    case JBV_I64:
      *out = n->vi64;
      break;
    case JBV_F64:
      *out = (int64_t) n->vf64;
      break;
    case JBV_NULL:
      *out = 0;
      break;
    case JBV_BOOL:
      *out = n->vbool;
      break;
    case JBV_STR:
      *out = iw_strtoll(n->vptr, 10, &rc);
      break;
    default:
      rc = IW_ERROR_TYPE_NOT_COMPATIBLE;
      break;
  }

finish:
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  return rc;
}

iwrc iwjsreg_at_f64(struct iwjsreg *reg, const char *path, double *out) {
  iwrc rc = 0;
  struct jbl_node *n;

  RCRET(reg->rlock_fn(reg->fn_data));
  RCC(rc, finish, jbn_at(reg->root, path, &n));

  switch (n->type) {
    case JBV_F64:
      *out = n->vf64;
      break;
    case JBV_I64:
      *out = (double) n->vi64;
      break;
    case JBV_NULL:
      *out = 0;
      break;
    case JBV_BOOL:
      *out = (double) n->vbool;
      break;
    case JBV_STR:
      *out = iw_strtod(n->vptr, &rc);
      break;
    default:
      rc = IW_ERROR_TYPE_NOT_COMPATIBLE;
      break;
  }

finish:
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  return rc;
}

iwrc iwjsreg_at_bool(struct iwjsreg *reg, const char *path, bool *out) {
  iwrc rc = 0;
  struct jbl_node *n;

  RCRET(reg->rlock_fn(reg->fn_data));
  RCC(rc, finish, jbn_at(reg->root, path, &n));

  switch (n->type) {
    case JBV_BOOL:
      *out = n->vbool;
      break;
    case JBV_F64:
      *out = n->vf64 != 0;
      break;
    case JBV_I64:
      *out = (double) n->vi64 != 0.0;
      break;
    case JBV_NULL:
      *out = 0;
      break;
    case JBV_STR:
      *out = strcmp(n->vptr, "true") == 0;
      break;
    default:
      rc = IW_ERROR_TYPE_NOT_COMPATIBLE;
      break;
  }

finish:
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  return rc;
}

// Converts a scalar node to its JSON text form.
static iwrc _node_as_str(const struct jbl_node *n, char **out) {
  char buf[IWNUMBUF_SIZE];
  const char *src;
  switch (n->type) {
    case JBV_STR:
      src = n->vptr;
      break;
    case JBV_BOOL:
      src = n->vbool ? "true" : "false";
      break;
    case JBV_NULL:
      src = "null";
      break;
    case JBV_I64:
      iwitoa(n->vi64, buf, IWNUMBUF_SIZE);
      src = buf;
      break;
    case JBV_F64: {
      size_t len = 0;
      iwjson_ftoa(n->vf64, buf, &len);
      src = buf;
      break;
    }
    default:
      return IW_ERROR_TYPE_NOT_COMPATIBLE;
  }
  *out = strdup(src);
  return *out ? 0 : iwrc_set_errno(IW_ERROR_ALLOC, errno);
}

iwrc iwjsreg_at_str(struct iwjsreg *reg, const char *path, char **out) {
  iwrc rc = 0;
  struct jbl_node *n;

  *out = 0;

  RCRET(reg->rlock_fn(reg->fn_data));
  RCC(rc, finish, jbn_at(reg->root, path, &n));
  RCC(rc, finish, _node_as_str(n, out));

finish:
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  return rc;
}

iwrc iwjsreg_copy(struct iwjsreg *reg, const char *path, struct iwpool *pool, struct jbl_node **out) {
  iwrc rc = 0;
  struct jbl_node *root;
  if (!reg || !out) {
    return IW_ERROR_INVALID_ARGS;
  }
  RCRET(reg->rlock_fn(reg->fn_data));
  if (path) {
    RCC(rc, finish, jbn_at(reg->root, path, &root));
  } else {
    root = reg->root;
  }
  rc = jbn_clone(root, out, pool);

finish:
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  return rc;
}

iwrc iwjsreg_set_i64(struct iwjsreg *reg, const char *key, int64_t value) {
  iwrc rc = 0;
  if (!reg || !reg->root || !key) {
    return IW_ERROR_INVALID_ARGS;
  }
  _IWJSREG_CHECK_WRITABLE(reg);
  struct jbl_node *nn = 0;
  char *nkey = 0;
  bool nn_alloc = false;

  RCRET(reg->wlock_fn(reg->fn_data));
  for (struct jbl_node *n = reg->root->child; n; n = n->next) {
    if (n->key && strcmp(n->key, key) == 0) {
      nn = n;
      break;
    }
  }

  if (!nn) {
    RCB(finish, nn = calloc(1, sizeof(*nn)));
    nn_alloc = true;
    nn->type = JBV_I64;
    nn->vi64 = value;
    RCB(finish, nkey = strdup(key));
  } else {
    _node_value_clear(nn);
    nn->type = JBV_I64;
    nn->vi64 = value;
  }
  reg->dirty = true;

finish:
  if (rc) {
    free(nkey);
  } else {
    if (nkey) {
      nn->key = nkey;
      nn->klidx = strlen(nkey);
      jbn_add_item(reg->root, nn);
    }
  }
  if (nn_alloc && !nn->parent) {
    free(nn);
  }
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  if (!rc && (reg->flags & IWJSREG_AUTOSYNC)) {
    rc = iwjsreg_sync(reg);
  }
  return rc;
}

iwrc iwjsreg_inc_i64(struct iwjsreg *reg, const char *key, int64_t inc, int64_t *out) {
  iwrc rc = 0;
  if (!reg || !reg->root || !key) {
    return IW_ERROR_INVALID_ARGS;
  }
  _IWJSREG_CHECK_WRITABLE(reg);
  struct jbl_node *nn = 0;
  char *nkey = 0;
  bool nn_alloc = false;

  RCRET(reg->wlock_fn(reg->fn_data));
  for (struct jbl_node *n = reg->root->child; n; n = n->next) {
    if (n->key && strcmp(n->key, key) == 0) {
      nn = n;
      break;
    }
  }

  if (!nn) {
    RCB(finish, nn = calloc(1, sizeof(*nn)));
    nn_alloc = true;
    nn->type = JBV_I64;
    RCB(finish, nkey = strdup(key));
  } else if (nn->type != JBV_I64) {
    _node_value_clear(nn);
    nn->type = JBV_I64;
    nn->vi64 = 0;
  }
  nn->vi64 += inc;
  if (out) {
    *out = nn->vi64;
  }
  reg->dirty = true;

finish:
  if (rc) {
    free(nkey);
  } else {
    if (nkey) {
      nn->key = nkey;
      nn->klidx = strlen(nkey);
      jbn_add_item(reg->root, nn);
    }
  }
  if (nn_alloc && !nn->parent) {
    free(nn);
  }
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  if (!rc && (reg->flags & IWJSREG_AUTOSYNC)) {
    rc = iwjsreg_sync(reg);
  }
  return rc;
}

iwrc iwjsreg_set_bool(struct iwjsreg *reg, const char *key, bool value) {
  iwrc rc = 0;
  if (!reg || !reg->root || !key) {
    return IW_ERROR_INVALID_ARGS;
  }
  _IWJSREG_CHECK_WRITABLE(reg);
  struct jbl_node *nn = 0;
  char *nkey = 0;
  bool nn_alloc = false;

  RCRET(reg->wlock_fn(reg->fn_data));
  for (struct jbl_node *n = reg->root->child; n; n = n->next) {
    if (n->key && strcmp(n->key, key) == 0) {
      nn = n;
      break;
    }
  }

  if (!nn) {
    RCB(finish, nn = calloc(1, sizeof(*nn)));
    nn_alloc = true;
    nn->type = JBV_BOOL;
    nn->vbool = value;
    RCB(finish, nkey = strdup(key));
  } else {
    _node_value_clear(nn);
    nn->type = JBV_BOOL;
    nn->vbool = value;
  }
  reg->dirty = true;

finish:
  if (rc) {
    free(nkey);
  } else {
    if (nkey) {
      nn->key = nkey;
      nn->klidx = strlen(nkey);
      jbn_add_item(reg->root, nn);
    }
  }
  if (nn_alloc && !nn->parent) {
    free(nn);
  }
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  if (!rc && (reg->flags & IWJSREG_AUTOSYNC)) {
    rc = iwjsreg_sync(reg);
  }
  return rc;
}

iwrc iwjsreg_get_str(struct iwjsreg *reg, const char *key, char **out) {
  iwrc rc = 0;
  if (!reg || !key || !out) {
    return IW_ERROR_INVALID_ARGS;
  }
  bool found = false;
  *out = 0;
  RCRET(reg->rlock_fn(reg->fn_data));
  for (struct jbl_node *n = reg->root->child; n; n = n->next) {
    if (n->key && strcmp(n->key, key) == 0) {
      found = true;
      rc = _node_as_str(n, out);
      break;
    }
  }
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  if (!rc && !found) {
    rc = IW_ERROR_NOT_EXISTS;
  }
  return rc;
}

iwrc iwjsreg_get_i64(struct iwjsreg *reg, const char *key, int64_t *out) {
  iwrc rc = 0;
  if (!reg || !key || !out) {
    return IW_ERROR_INVALID_ARGS;
  }
  bool found = false;
  *out = 0;
  RCRET(reg->rlock_fn(reg->fn_data));
  for (struct jbl_node *n = reg->root->child; n; n = n->next) {
    if (n->key && strcmp(n->key, key) == 0) {
      if (n->type == JBV_I64) {
        *out = n->vi64;
        found = true;
        break;
      }
    }
  }
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  if (!rc && !found) {
    rc = IW_ERROR_NOT_EXISTS;
  }
  return rc;
}

iwrc iwjsreg_get_bool(struct iwjsreg *reg, const char *key, bool *out) {
  iwrc rc = 0;
  if (!reg || !key || !out) {
    return IW_ERROR_INVALID_ARGS;
  }
  bool found = false;
  *out = 0;
  RCRET(reg->rlock_fn(reg->fn_data));
  for (struct jbl_node *n = reg->root->child; n; n = n->next) {
    if (n->key && strcmp(n->key, key) == 0) {
      if (n->type == JBV_BOOL) {
        *out = n->vbool;
        found = true;
        break;
      }
    }
  }
  IWRC(reg->unlock_fn(reg->fn_data), rc);
  if (!rc && !found) {
    rc = IW_ERROR_NOT_EXISTS;
  }
  return rc;
}
