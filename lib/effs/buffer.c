// Buffer
// ======

#include <stdlib.h>

typedef struct {
  u32 refs;
  u32 len;
  u32 cap;
  uint8_t* data;
} BufCore;

typedef struct {
  BufCore* core;
  u32 off;
  u32 len;
} BufView;

static u32 buf_live_cores = 0;

static BufView* buf_view(Term t) {
  return (BufView*)(intptr_t)io_hand_v(t);
}

static void buf_reserve(BufCore* c, u32 need) {
  if (need <= c->cap) {
    return;
  }
  u32 cap = c->cap == 0 ? 64 : c->cap;
  while (cap < need) {
    if (cap > (1u << 30)) {
      cap = need;
      break;
    }
    cap *= 2;
  }
  c->data = io_mem(realloc(c->data, cap));
  c->cap = cap;
}

static void buf_core_free(BufCore* c) {
  free(c->data);
  free(c);
  buf_live_cores -= 1;
}

// Consome a lista sem copiar os bytes para outra lista.
static void buf_drop_list(Env e, Term xs) {
  while (term_aux(xs) == CID_CON) {
    Term fb[2];
    spare_free(e, cls_fit(2), ctr_take(e, xs, 2, fb));
    xs = fb[1];
  }
}

#ifdef CID_BUF_NEW

Term buf_new_run(Env e, Term* f, IoWork* w) {
  (void)e;
  (void)f;
  (void)w;
  BufCore* c = io_mem(malloc(sizeof(BufCore)));
  c->refs = 1;
  c->len = 0;
  c->cap = 0;
  c->data = NULL;
  BufView* v = io_mem(malloc(sizeof(BufView)));
  v->core = c;
  v->off = 0;
  v->len = 0;
  buf_live_cores += 1;
  return io_hand((intptr_t)v);
}

static void __attribute__((constructor)) buf_new_use(void) {
  io_eff(CID_BUF_NEW, buf_new_run, 0);
}

#endif

#ifdef CID_BUF_PUSH

Term buf_push_run(Env e, Term* f, IoWork* w) {
  (void)w;
  BufView* v = buf_view(f[0]);
  Term xs = f[1];
  u32 n = (u32)f[2];
  u32 packed = term_aux(f[3]) == CID_TRUE;
  if (v == NULL || v->core == NULL || v->off != 0
      || v->len != v->core->len) {
    buf_drop_list(e, xs);
    return io_hand((intptr_t)v);
  }
  BufCore* c = v->core;
  u32 old = c->len;
  buf_reserve(c, old + n);
  u32 done = 0;
  while (term_aux(xs) == CID_CON) {
    Term fb[2];
    spare_free(e, cls_fit(2), ctr_take(e, xs, 2, fb));
    u32 word = (u32)fb[0];
    xs = fb[1];
    if (done >= n) {
      continue;
    }
    if (!packed) {
      c->data[old + done] = (uint8_t)(word & 255);
      done += 1;
    } else if (done + 4 <= n) {
      c->data[old + done] = (uint8_t)(word >> 24);
      c->data[old + done + 1] = (uint8_t)(word >> 16);
      c->data[old + done + 2] = (uint8_t)(word >> 8);
      c->data[old + done + 3] = (uint8_t)word;
      done += 4;
    } else {
      u32 rem = n - done;
      if (rem >= 1) {
        c->data[old + done] = (uint8_t)(word >> 24);
      }
      if (rem >= 2) {
        c->data[old + done + 1] = (uint8_t)(word >> 16);
      }
      if (rem >= 3) {
        c->data[old + done + 2] = (uint8_t)(word >> 8);
      }
      done += rem;
    }
  }
  c->len = old + done;
  v->len = c->len;
  return io_hand((intptr_t)v);
}

static void __attribute__((constructor)) buf_push_use(void) {
  io_eff(CID_BUF_PUSH, buf_push_run, 0);
}

#endif

#ifdef CID_BUF_LEN

Term buf_len_run(Env e, Term* f, IoWork* w) {
  (void)e;
  (void)w;
  BufView* v = buf_view(f[0]);
  u32 n = v == NULL ? 0 : v->len;
  return io_tup(e, io_hand((intptr_t)v), (Term)n);
}

static void __attribute__((constructor)) buf_len_use(void) {
  io_eff(CID_BUF_LEN, buf_len_run, 0);
}

#endif

#ifdef CID_BUF_SLICE

Term buf_slice_run(Env e, Term* f, IoWork* w) {
  (void)w;
  BufView* v = buf_view(f[0]);
  u32 off = (u32)f[1];
  u32 len = (u32)f[2];
  if (v == NULL || v->core == NULL) {
    return io_tup(e, io_hand((intptr_t)v), io_hand((intptr_t)v));
  }
  u32 start = off < v->len ? off : v->len;
  u32 n = len;
  if (n > v->len - start) {
    n = v->len - start;
  }
  BufView* s = io_mem(malloc(sizeof(BufView)));
  s->core = v->core;
  s->off = v->off + start;
  s->len = n;
  s->core->refs += 1;
  return io_tup(e, io_hand((intptr_t)v), io_hand((intptr_t)s));
}

static void __attribute__((constructor)) buf_slice_use(void) {
  io_eff(CID_BUF_SLICE, buf_slice_run, 0);
}

#endif

#ifdef CID_BUF_PEEK

Term buf_peek_run(Env e, Term* f, IoWork* w) {
  (void)w;
  BufView* v = buf_view(f[0]);
  u32 off = (u32)f[1];
  u32 got = 0;
  if (v != NULL && v->core != NULL && off < v->len) {
    got = (u32)v->core->data[v->off + off];
  }
  return io_tup(e, io_hand((intptr_t)v), (Term)got);
}

static void __attribute__((constructor)) buf_peek_use(void) {
  io_eff(CID_BUF_PEEK, buf_peek_run, 0);
}

#endif

#ifdef CID_BUF_READ

Term buf_read_run(Env e, Term* f, IoWork* w) {
  (void)w;
  BufView* v = buf_view(f[0]);
  u32 off = (u32)f[1];
  u32 len = (u32)f[2];
  u32 start = 0;
  u32 n = 0;
  if (v != NULL && v->core != NULL) {
    start = off < v->len ? off : v->len;
    n = len;
    if (n > v->len - start) {
      n = v->len - start;
    }
  }
  Term xs = term_pak(CID_NIL, 0);
  for (u32 i = n; i > 0; i -= 1) {
    u32 b = (u32)v->core->data[v->off + start + i - 1];
    xs = io_node(e, CID_CON, (Term)b, xs);
  }
  return io_tup(e, io_hand((intptr_t)v), xs);
}

static void __attribute__((constructor)) buf_read_use(void) {
  io_eff(CID_BUF_READ, buf_read_run, 0);
}

#endif

#ifdef CID_BUF_RELEASE

Term buf_release_run(Env e, Term* f, IoWork* w) {
  (void)e;
  (void)w;
  BufView* v = buf_view(f[0]);
  if (v != NULL) {
    BufCore* c = v->core;
    v->core = NULL;
    if (c != NULL) {
      c->refs -= 1;
      if (c->refs == 0) {
        buf_core_free(c);
      }
    }
    free(v);
  }
  return term_pak(CID_UNIT, 0);
}

static void __attribute__((constructor)) buf_release_use(void) {
  io_eff(CID_BUF_RELEASE, buf_release_run, 0);
}

#endif

#ifdef CID_BUF_LIVE

Term buf_live_run(Env e, Term* f, IoWork* w) {
  (void)e;
  (void)f;
  (void)w;
  return (Term)buf_live_cores;
}

static void __attribute__((constructor)) buf_live_use(void) {
  io_eff(CID_BUF_LIVE, buf_live_run, 0);
}

#endif
