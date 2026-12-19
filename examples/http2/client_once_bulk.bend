# HTTPX bulk fetch against a real-world HTTPS API (manual only — not in
# check.sh). GETs the Binance spot exchangeInfo feed (~5.8 MB JSON) via
# HTTP2.client.once (secure TLS, H2 with H1 fallback) and prints the
# status, the body length in bytes, and the first 200 bytes.
# Usage: bend examples/http2/httpx_fetch_bulk.bend -o /tmp/opencode/fetchbulk
#        /tmp/opencode/fetchbulk
import Base
import ../../lib/http2.bend as HTTP2
import ../../lib/http.bend as HTTP

def report_fail(+c: U32, +e: String) -> IO(Unit):
  do IO<Unit>:
    _ : Unit <- IO.print("FAIL " ++ U32.show(c) ++ " " ++ e)
    IO.die(Unit, 1, "")

def report_body(+status: U32, +body: List<&2, U32>) -> IO(Unit):
  do IO<Unit>:
    _ : Unit <- IO.print("STATUS " ++ U32.show(status))
    _ : Unit <- IO.print("LEN " ++ U32.show(HTTP.x_len32(body)))
    _ : Unit <- IO.print("HEAD " ++ HTTP.x_bytes_str(HTTP.x_take32(200, body)))
    _ : Unit <- IO.print("DONE 3/3")
    IO.die(Unit, 0, "")

def report_resp(resp: HTTP.Response) -> IO(Unit):
  match resp:
    case HTTP.Response{+status, +headers, +body}:
      report_body(status, body)

def report(r: Result<&1, &1, U32 & String, HTTP.Response>) -> IO(Unit):
  match r:
    case Fail{(c, e)}:
      report_fail(c, e)
    case Done{+resp}:
      report_resp(resp)

def main() -> IO(Unit):
  do IO<Unit>:
    _ : Unit <- IO.print("STEP dial api.binance.com:443")
    r : Result<&1, &1, U32 & String, HTTP.Response> <- HTTP2.client.once("api.binance.com", 443, HTTP.Request{"GET", "/api/v3/exchangeInfo?symbolStatus=TRADING&permissions=SPOT", Nil{}, HTTP.body_flat(Nil{})})
    report(r)
