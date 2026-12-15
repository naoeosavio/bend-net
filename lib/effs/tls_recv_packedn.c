// TLS recv with count: one SSL_read of at most max bytes, packed
// four per cell (start-aligned, tail left-aligned), answering the
// words with the exact byte count.
// WANT_READ parks on POLLIN, WANT_WRITE on POLLOUT. The handle is a
// TlsConn*; an orderly shutdown (read 0) answers the empty list.
#include <dlfcn.h>
#include <poll.h>
#include <unistd.h>
#include <string.h>

#ifndef TLS_CONN_DEFINED
#define TLS_CONN_DEFINED
struct TlsConn {
  void* ssl;
  void* ctx;
  int   fd;
};
#endif

static void*          tls_rpn_h = NULL;
static pthread_mutex_t tls_rpn_gate = PTHREAD_MUTEX_INITIALIZER;
static int            tls_rpn_ready = 0;
static int   (*r_SSL_read)(void*, void*, int);
static int   (*r_SSL_get_error)(void*, int);
static void  (*r_ERR_clear_error)(void);

static u32 tls_rpn_init(void) {
  pthread_mutex_lock(&tls_rpn_gate);
  if (tls_rpn_ready) {
    pthread_mutex_unlock(&tls_rpn_gate);
    return 0;
  }
  tls_rpn_h = dlopen("libssl.so.3", RTLD_NOW);
  if (tls_rpn_h == NULL) {
    tls_rpn_h = dlopen("libssl.so", RTLD_NOW);
  }
  if (tls_rpn_h == NULL) {
    pthread_mutex_unlock(&tls_rpn_gate);
    return 616;
  }
#define TLS_R_SYM(n)                                    \
  r_##n = dlsym(tls_rpn_h, #n);                           \
  if (r_##n == NULL) {                                  \
    pthread_mutex_unlock(&tls_rpn_gate);                  \
    return 616;                                         \
  }
  TLS_R_SYM(SSL_read)
  TLS_R_SYM(SSL_get_error)
  TLS_R_SYM(ERR_clear_error)
#undef TLS_R_SYM
  tls_rpn_ready = 1;
  pthread_mutex_unlock(&tls_rpn_gate);
  return 0;
}

static Term tls_recv_packedn_pack(Env e, IoWork* w) {
  Term r;
  if (w->code) {
    r = io_fail(e, w->code, w->code == 616 ? "tls error" : NULL);
  } else {
    Term xs = term_pak(CID_NIL, 0);
    uint8_t* b = (uint8_t*)w->data;
    u64 n = w->size;
    u64 groups = (n + 3) / 4;
    u64 g = groups;
    while (g > 0) {
      g -= 1;
      u64 base = g * 4;
      u64 rem = n - base;
      u32 v = 0;
      u64 j;
      for (j = 0; j < rem && j < 4; j += 1) {
        v = (v << 8) | (u32)b[base + j];
      }
      if (rem < 4) {
        v <<= 8 * (4 - rem);
      }
      xs = io_node(e, CID_CON, v, xs);
    }
    r = io_done(e, io_tup(e, xs, (Term)n));
  }
  free(w->data);
  w->data = NULL;
  return io_tup(e, io_hand(w->hand), r);
}

static Term tls_recv_packedn_more(Env e, IoWork* w) {
  struct TlsConn* c = (struct TlsConn*)(intptr_t)w->hand;
  // A stale error from another SSL object makes SSL_get_error answer
  // SSL_ERROR_SSL for a WANT_READ. Clear the queue before the call.
  r_ERR_clear_error();
  int n = r_SSL_read(c->ssl, w->data, (int)w->made);
  if (n < 0) {
    int err = r_SSL_get_error(c->ssl, n);
    if (err == 2) {
      return io_wait_on(w, c->fd, POLLIN, 0, tls_recv_packedn_more);
    }
    if (err == 3) {
      return io_wait_on(w, c->fd, POLLOUT, 0, tls_recv_packedn_more);
    }
    w->code = 616;
    w->size = 0;
    return tls_recv_packedn_pack(e, w);
  }
  // n == 0 is an orderly shutdown: answer what we hold (empty here,
  // single-shot read), not an error.
  w->size = n < 0 ? 0 : (u64)n;
  w->code = 0;
  return tls_recv_packedn_pack(e, w);
}

Term tls_recv_packedn_run(Env e, Term* f, IoWork* w) {
  u32 q = tls_rpn_init();
  if (q != 0) {
    Term r = io_fail(e, q, "tls error");
    return io_tup(e, f[0], r);
  }
  w->hand = (intptr_t)io_hand_v(f[0]);
  w->made = f[1] < INT32_MAX ? (intptr_t)f[1] : INT32_MAX;
  if (w->made <= 0) {
    w->made = 1;
  }
  w->data = io_mem(malloc((size_t)w->made + 1));
  w->size = 0;
  w->code = 0;
  return tls_recv_packedn_more(e, w);
}

static void __attribute__((constructor)) tls_recv_packedn_use(void) {
  io_eff(CID_TLS_RECV_PACKEDN, tls_recv_packedn_run, 0);
}
