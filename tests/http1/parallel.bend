# io (parallel): the H1 parallel client (task-110).
# Covers per-request results, slot in the event, Cancel of one slot, worker
# reconnect on close, ordered list, per-request failure, and the limit rules.
import Base
import ../../lib/tcp.bend as TCP
import ../../lib/http1.bend as HTTP1
import ../../lib/http.bend as HTTP

def listen_retry(port: U32, r: Result<&1, &1, (U32 & String), Listener>, rest: IO(Listener & U32)) -> IO(Listener & U32):
  match r:
    case Done{l}:
      IO.pure(Listener & U32, (l, port))
    case Fail{e}:
      rest

def listen_any(tries: Nat, +port: U32) -> IO(Listener & U32):
  match tries:
    case 0n:
      IO.die(Listener & U32, 1, "no free tcp port")
    case 1n+t:
      rest = listen_any(t, (port + 1 : U32))
      do IO<Listener & U32>:
        r : Result<&1, &1, (U32 & String), Listener> <- TCP.listen_backlog(port, TCP.LISTEN_BACKLOG())
        listen_retry(port, r, rest)

def req_path(path: String) -> HTTP1.H1Req:
  HTTP1.H1Req{"GET", path, Nil{}, HTTP.body_flat(Nil{})}

def srv_a() -> HTTP1.H1Resp:
  HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("a"))
def srv_b() -> HTTP1.H1Resp:
  HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("bb"))
def srv_c() -> HTTP1.H1Resp:
  HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("ccc"))
def srv_d() -> HTTP1.H1Resp:
  HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("dddd"))
def srv_close() -> HTTP1.H1Resp:
  HTTP1.resp(200, [HTTP.Hdr{"connection", "close"}], HTTP.x_str_bytes("hello"))
def srv_hello() -> HTTP1.H1Resp:
  HTTP1.resp(200, Nil{}, HTTP.x_str_bytes("hello"))

def srv_pick(pa: Bool, pb: Bool, pc: Bool, pd: Bool, pclose: Bool) -> HTTP1.H1Resp:
  match pa:
    case True{}:
      srv_a()
    case False{}:
      match pb:
        case True{}:
          srv_b()
        case False{}:
          match pc:
            case True{}:
              srv_c()
            case False{}:
              match pd:
                case True{}:
                  srv_d()
                case False{}:
                  match pclose:
                    case True{}:
                      srv_close()
                    case False{}:
                      srv_hello()

def srv(req: HTTP1.H1Req) -> HTTP1.H1Resp:
  match req:
    case HTTP1.H1Req{method, +path, headers, body}:
      srv_pick(String.eq(path, "/a"), String.eq(path, "/b"), String.eq(path, "/c"), String.eq(path, "/d"), String.eq(path, "/close"))

def h_ok(ev: HTTP1.H1CliEv) -> HTTP1.H1CliOut:
  match ev:
    case HTTP1.H1CliHead{slot, head}:
      HTTP1.H1CliContinue{}
    case HTTP1.H1CliData{slot, +buf, len, +fin}:
      HTTP1.H1CliContinue{}

def h_slot1.go(slot: U32) -> HTTP1.H1CliOut:
  match slot:
    case 1:
      HTTP1.H1CliCancel{}
    case _:
      HTTP1.H1CliContinue{}

def h_slot1(ev: HTTP1.H1CliEv) -> HTTP1.H1CliOut:
  match ev:
    case HTTP1.H1CliHead{slot, head}:
      h_slot1.go(slot)
    case HTTP1.H1CliData{slot, +buf, len, +fin}:
      HTTP1.H1CliContinue{}

def seq_stream_ok(rs: List<&2, HTTP1.H1ParRes>, +i: U32, n: U32, +ok: Bool) -> Bool:
  match rs:
    case Nil{}:
      Bool.and(ok, U32.is_eq(i, n))
    case HTTP1.H1ParDone{+b, k} <> t:
      seq_stream_ok(t, (i + 1 : U32), n, Bool.and(ok, U32.is_eq(b, (i + 1 : U32))))
    case HTTP1.H1ParFail{code, msg} <> t:
      False{}

def seq_stream(rs: List<&2, HTTP1.H1ParRes>) -> Bool:
  seq_stream_ok(rs, 0, 4, True{})

def cancel_ok(rs: List<&2, HTTP1.H1ParRes>) -> Bool:
  match rs:
    case HTTP1.H1ParDone{+b0, k0} <> HTTP1.H1ParFail{code, msg} <> HTTP1.H1ParDone{+b2, k2} <> Nil{}:
      Bool.and(U32.is_eq(b0, 5), Bool.and(U32.is_eq(b2, 5), U32.is_eq(code, 8)))
    case _:
      False{}

def all_done5(rs: List<&2, HTTP1.H1ParRes>, +n: U32, +i: U32, +ok: Bool) -> Bool:
  match rs:
    case Nil{}:
      Bool.and(ok, U32.is_eq(i, n))
    case HTTP1.H1ParDone{+b, k} <> t:
      all_done5(t, n, (i + 1 : U32), Bool.and(ok, U32.is_eq(b, 5)))
    case HTTP1.H1ParFail{code, msg} <> t:
      False{}

def all_fail_stream(rs: List<&2, HTTP1.H1ParRes>, +i: U32, n: U32, +ok: Bool) -> Bool:
  match rs:
    case Nil{}:
      Bool.and(ok, U32.is_eq(i, n))
    case HTTP1.H1ParFail{code, msg} <> t:
      all_fail_stream(t, (i + 1 : U32), n, True{})
    case _:
      False{}

def buf_want(i: U32) -> U32:
  match i:
    case 0:
      1
    case 1:
      2
    case _:
      5

def seq_buf_ok(rs: List<&2, HTTP1.H1ParBuf>, +i: U32, n: U32, +ok: Bool) -> Bool:
  match rs:
    case Nil{}:
      Bool.and(ok, U32.is_eq(i, n))
    case HTTP1.H1ParOk{resp} <> t:
      match resp:
        case HTTP1.H1Resp{status, headers, body}:
          seq_buf_ok(t, (i + 1 : U32), n, Bool.and(ok, U32.is_eq(HTTP.body_len(body), buf_want(i))))
    case HTTP1.H1ParErr{code, msg} <> t:
      False{}

def all_fail_buf(rs: List<&2, HTTP1.H1ParBuf>, +i: U32, n: U32, +ok: Bool) -> Bool:
  match rs:
    case Nil{}:
      Bool.and(ok, U32.is_eq(i, n))
    case HTTP1.H1ParErr{code, msg} <> t:
      all_fail_buf(t, (i + 1 : U32), n, True{})
    case _:
      False{}

def b2u(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def score(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>>) -> IO(U32):
  match r:
    case Done{+rs}:
      IO.pure(U32, b2u(cancel_ok(rs)))
    case Fail{e}:
      IO.pure(U32, 0)

def score_close(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>>) -> IO(U32):
  match r:
    case Done{+rs}:
      IO.pure(U32, b2u(all_done5(rs, 3, 0, True{})))
    case Fail{e}:
      IO.pure(U32, 0)

def score_order(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>>) -> IO(U32):
  match r:
    case Done{+rs}:
      IO.pure(U32, b2u(seq_stream(rs)))
    case Fail{e}:
      IO.pure(U32, 0)

def score_fail(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>>) -> IO(U32):
  match r:
    case Done{+rs}:
      IO.pure(U32, b2u(all_fail_stream(rs, 0, 2, True{})))
    case Fail{e}:
      IO.pure(U32, 0)

def score_buf(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParBuf>>) -> IO(U32):
  match r:
    case Done{+rs}:
      IO.pure(U32, b2u(seq_buf_ok(rs, 0, 3, True{})))
    case Fail{e}:
      IO.pure(U32, 0)

def score_buf_fail(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParBuf>>) -> IO(U32):
  match r:
    case Done{+rs}:
      IO.pure(U32, b2u(all_fail_buf(rs, 0, 2, True{})))
    case Fail{e}:
      IO.pure(U32, 0)

def start(l: Listener) -> IO(Chan(Unit)):
  IO.fork(Unit, HTTP1.server.on(~srv, l))

def start_once(l: Listener) -> IO(Chan(Unit)):
  IO.fork(Unit, HTTP1.server.once(~srv, l))

def stream_cancel(l: Listener, +port: U32) -> IO(U32):
  do IO<U32>:
    c : Chan(Unit) <- start(l)
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>> <- HTTP1.client.stream.parallel(~h_slot1, "127.0.0.1", port, [req_path("/ok"), req_path("/ok"), req_path("/ok")], 1, False{})
    found : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>> <- IO.pure(Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>>, r)
    score(found)

def stream_close(l: Listener, +port: U32) -> IO(U32):
  do IO<U32>:
    c : Chan(Unit) <- start(l)
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>> <- HTTP1.client.stream.parallel(~h_ok, "127.0.0.1", port, [req_path("/close"), req_path("/close"), req_path("/close")], 1, False{})
    score_close(r)

def stream_order(l: Listener, +port: U32) -> IO(U32):
  do IO<U32>:
    c : Chan(Unit) <- start(l)
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>> <- HTTP1.client.stream.parallel(~h_ok, "127.0.0.1", port, [req_path("/a"), req_path("/b"), req_path("/c"), req_path("/d")], 2, False{})
    score_order(r)

def score_reuse(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>>) -> IO(U32):
  match r:
    case Done{+rs}:
      IO.pure(U32, b2u(seq_stream_ok(rs, 0, 3, True{})))
    case Fail{e}:
      IO.pure(U32, 0)

def stream_reuse(l: Listener, +port: U32) -> IO(U32):
  do IO<U32>:
    c : Chan(Unit) <- start_once(l)
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>> <- HTTP1.client.stream.parallel(~h_ok, "127.0.0.1", port, [req_path("/a"), req_path("/b"), req_path("/c")], 1, False{})
    score_reuse(r)

def stream_fail() -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>> <- HTTP1.client.stream.parallel(~h_ok, "127.0.0.1", 1, [req_path("/ok"), req_path("/ok")], 2, False{})
    score_fail(r)

def buf_order(l: Listener, +port: U32) -> IO(U32):
  do IO<U32>:
    c : Chan(Unit) <- start_once(l)
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParBuf>> <- HTTP1.client.parallel("127.0.0.1", port, [req_path("/a"), req_path("/b"), req_path("/close")], 1)
    score_buf(r)

def buf_fail() -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParBuf>> <- HTTP1.client.parallel("127.0.0.1", 1, [req_path("/ok"), req_path("/ok")], 2)
    score_buf_fail(r)

def empty_res(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>>) -> Bool:
  match r:
    case Done{+rs}:
      List.is_empty(&2, HTTP1.H1ParRes, rs)
    case Fail{e}:
      False{}

def empty_buf(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParBuf>>) -> Bool:
  match r:
    case Done{+rs}:
      List.is_empty(&2, HTTP1.H1ParBuf, rs)
    case Fail{e}:
      False{}

def fail400_res(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>>) -> Bool:
  match r:
    case Fail{e}:
      match e:
        case (code, msg):
          U32.is_eq(code, 400)
    case Done{+rs}:
      False{}

def fail400_buf(r: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParBuf>>) -> Bool:
  match r:
    case Fail{e}:
      match e:
        case (code, msg):
          U32.is_eq(code, 400)
    case Done{+rs}:
      False{}

def limits_score(r0: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>>, r1: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>>, r2: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>>, r3: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParBuf>>, r4: Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParBuf>>) -> U32:
  b2u(Bool.and(empty_res(r0), Bool.and(fail400_res(r1), Bool.and(fail400_res(r2), Bool.and(empty_buf(r3), fail400_buf(r4))))))

def limits(l: Listener, +port: U32) -> IO(U32):
  do IO<U32>:
    c : Chan(Unit) <- start(l)
    r0 : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>> <- HTTP1.client.stream.parallel(~h_ok, "127.0.0.1", port, Nil{}, 2, False{})
    r1 : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>> <- HTTP1.client.stream.parallel(~h_ok, "127.0.0.1", port, [req_path("/ok")], 0, False{})
    r2 : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParRes>> <- HTTP1.client.stream.parallel(~h_ok, "127.0.0.1", port, [req_path("bad")], 2, False{})
    r3 : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParBuf>> <- HTTP1.client.parallel("127.0.0.1", port, Nil{}, 2)
    r4 : Result<&1, &1, U32 & String, List<&2, HTTP1.H1ParBuf>> <- HTTP1.client.parallel("127.0.0.1", port, [req_path("/ok")], 0)
    IO.pure(U32, limits_score(r0, r1, r2, r3, r4))

def run_cases(l1: Listener & U32, l2: Listener & U32, l3: Listener & U32, l4: Listener & U32, l5: Listener & U32, l6: Listener & U32) -> IO(U32):
  (la, +pa) = l1
  (lb, +pb) = l2
  (lc, +pc) = l3
  (ld, +pd) = l4
  (le, +pe) = l5
  (lf, +pf) = l6
  do IO<U32>:
    +a : U32 <- stream_cancel(la, pa)
    +b : U32 <- stream_close(lb, pb)
    +c : U32 <- stream_order(lc, pc)
    +d : U32 <- stream_fail()
    +e : U32 <- buf_order(ld, pd)
    +f : U32 <- buf_fail()
    +g : U32 <- limits(le, pe)
    +h : U32 <- stream_reuse(lf, pf)
    +total : U32 = (a + b + c + d + e + f + g + h : U32)
    IO.print(U32.show(total))
    IO.pure(U32, total)

def main() -> IO(U32):
  do IO<U32>:
    l1 : Listener & U32 <- listen_any(32n, 18600)
    l2 : Listener & U32 <- listen_any(32n, 18600)
    l3 : Listener & U32 <- listen_any(32n, 18600)
    l4 : Listener & U32 <- listen_any(32n, 18600)
    l5 : Listener & U32 <- listen_any(32n, 18600)
    l6 : Listener & U32 <- listen_any(32n, 18600)
    r : U32 <- run_cases(l1, l2, l3, l4, l5, l6)
    z : Unit <- IO.die(Unit, 0, "")
    IO.pure(U32, r)

#|8
