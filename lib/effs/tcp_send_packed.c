// TCP
// ===

// Unpacks the List<&2, U32> (the same type as send_bytes, four bytes per
// cell, big-endian) into the socket: the inverse of recv_packed. A full
// socket parks until writable, like send_bytes.
static Term send_packed_more(Env e, IoWork* w) {
  int fd = (int)w->hand;
  while (w->code == 0 && (u64)w->made < w->size) {
    ssize_t n = send(fd, w->data + w->made, w->size - (u64)w->made, 0);
    if (n < 0 && errno == EAGAIN) {
      return io_wait_on(w, fd, POLLOUT, 0, send_packed_more);
    }
    w->made += io_sys_end(w, n);
  }
  Term r = w->code != 0 ? io_fail(e, w->code, NULL)
    : io_done(e, term_pak(CID_UNIT, 0));
  free(w->data);
  return io_tup(e, io_hand(w->hand), r);
}

Term send_packed_run(Env e, Term* f, IoWork* w) {
  u64  cap = 64;
  Term xs  = f[1];
  w->hand = (intptr_t)io_hand_v(f[0]);
  w->made = 0;
  w->code = 0;
  w->size = 0;
  w->data = io_mem(malloc(cap));
  while (term_aux(xs) == CID_CON) {
    Term fb[2];
    spare_free(e, cls_fit(2), ctr_take(e, xs, 2, fb));
    if (w->size + 4 > cap) {
      while (w->size + 4 > cap) { cap *= 2; }
      w->data = io_mem(realloc(w->data, cap));
    }
    u32 v = (u32)fb[0];
    w->data[w->size++] = (char)((v >> 24) & 255);
    w->data[w->size++] = (char)((v >> 16) & 255);
    w->data[w->size++] = (char)((v >> 8) & 255);
    w->data[w->size++] = (char)(v & 255);
    xs = fb[1];
  }
  return send_packed_more(e, w);
}

static void __attribute__((constructor)) send_packed_use(void) {
  io_eff(CID_SEND_PACKED, send_packed_run, 0);
}
