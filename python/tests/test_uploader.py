import importlib.machinery as im, importlib.util as iu, json, os, pathlib, random, signal, socket, threading, time, unittest, urllib.parse as up

def _load():
    try:
        from openlist_client import Uploader
        return Uploader
    except ModuleNotFoundError:
        root = pathlib.Path(__file__).resolve().parents[2]
        for p in ("debug", "release"):
            so = root / "target" / p / "libopenlist_client.so"
            if so.is_file():
                ldr = im.ExtensionFileLoader("openlist_client", str(so))
                mod = iu.module_from_spec(iu.spec_from_loader("openlist_client", ldr))
                ldr.exec_module(mod)
                return mod.Uploader
        raise

Uploader = _load()

def _http(st, body, ct="application/json", extra=None):
    raw = body.encode() if isinstance(body, str) else body
    hdrs = [f"HTTP/1.1 {st} X", f"Content-Type: {ct}", f"Content-Length: {len(raw)}", "Connection: close"]
    hdrs += [f"{k}: {v}" for k, v in (extra or {}).items()]
    return ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + raw

def _json(code, msg="success", data=None):
    return _http(200, json.dumps({"code": code, "message": msg, "data": data}))

class _Server:
    def __init__(self):
        self.handler, self.reqs = (lambda _r: _json(200)), []
        self._lock, self._stop = threading.Lock(), threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0)); self._sock.listen(16); self._sock.settimeout(0.05)
        self.url = f"http://{self._sock.getsockname()[0]}:{self._sock.getsockname()[1]}"
        self._t = threading.Thread(target=self._serve, daemon=True); self._t.start()

    def reset(self, fn):
        with self._lock: self.reqs.clear(); self.handler = fn

    def _serve(self):
        while not self._stop.is_set():
            try: conn, _ = self._sock.accept()
            except socket.timeout: continue
            except OSError: break
            with conn:
                conn.settimeout(5.0)
                buf = bytearray()
                while b"\r\n\r\n" not in buf and (ch := conn.recv(4096)): buf.extend(ch)
                if b"\r\n\r\n" not in buf: continue
                end = buf.index(b"\r\n\r\n")
                lines = bytes(buf[:end]).decode("iso-8859-1").split("\r\n")
                method, target, _ = lines[0].split(" ", 2)
                hs = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:])}
                body, cl = bytearray(buf[end + 4:]), int(hs.get("content-length", "0"))
                while len(body) < cl and (ch := conn.recv(cl - len(body))): body.extend(ch)
                req = {"method": method, "target": target, "headers": hs, "body": bytes(body[:cl])}
                with self._lock: self.reqs.append(req); fn = self.handler
                if (rep := fn(req)) is not None: conn.sendall(rep)

    def close(self):
        self._stop.set(); self._sock.close(); self._t.join(5.0)

class UploaderInvariantTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = _Server()
        cls.seed = int(os.environ.get("OPENLIST_TEST_SEED", "68402026001"))

    @classmethod
    def tearDownClass(cls):
        cls.srv.close()

    def test_validation(self):  # I-39, BUG-31
        for bad in ("not-a-url", "ftp://127.0.0.1:5244", "http://u:p@127.0.0.1:5244", "http://u@127.0.0.1:5244"):
            with self.assertRaises(ValueError) as cx: Uploader(bad, "tok")
            self.assertIn(str(cx.exception), ("invalid OpenList URL", "invalid OpenList settings"))
        for bad in ("", "tok\n", "tok\r\nX: 1", "tok\0"):
            with self.assertRaises(ValueError) as cx: Uploader(self.srv.url, bad)
            self.assertEqual(str(cx.exception), "invalid OpenList settings")
        self.srv.reset(lambda _r: _json(200))
        u = Uploader(self.srv.url, "tok")
        for p in ("/", "/a/../b", "/a\\b", "/a/\0b"):
            with self.assertRaises(RuntimeError) as cx: u.put_bytes(p, b"x")
            self.assertEqual(str(cx.exception), "openlist_put_failed")
        for d in ("not-bytes", 123):
            with self.assertRaises(TypeError): u.put_bytes("/dir/a", d)
        self.assertEqual(self.srv.reqs, [])

    def test_wire_contract_and_fuzz(self):  # I-40
        rng = random.Random(self.seed)
        cases = [
            ("", "/dir/海报 1+%23.jpg", "/dir/海报 1+%23.jpg", None, False),
            ("/openlist", "dir//sub/empty.bin", "/dir/sub/empty.bin", {"task": {"id": "t1"}}, True),
            ("", "/dir/%2e%2e/a+b#c", "/dir/%2e%2e/a+b#c", None, False),
            ("", "/dir/line\r\n.bin", "/dir/line\r\n.bin", None, True),
        ]
        for i, (pfx, raw, norm, dv, ba) in enumerate(cases):
            data = b"" if i == 1 else rng.randbytes(rng.choice((5, 257, 4096)))
            self.srv.reset(lambda _r, d=dv: _json(200, "success", d))
            Uploader(f"{self.srv.url}{pfx}", "s-tok").put_bytes(raw, bytearray(data) if ba else data)
            self.assertEqual(len(self.srv.reqs), 1)
            r = self.srv.reqs[0]
            self.assertEqual((r["method"], r["target"], r["body"]), ("PUT", f"{pfx}/api/fs/put", data))
            self.assertEqual(up.unquote(r["headers"]["file-path"]), norm)
            exp = {"authorization": "s-tok", "content-type": "application/octet-stream", "as-task": "false", "overwrite": "false"}
            self.assertEqual({k: r["headers"][k] for k in exp}, exp)

    def test_exception_partition(self):  # I-41, BUG-32
        tok, leak = "CANARY_TOK", "CANARY_BODY"
        uncertain = [
            ("drop", lambda _r: None),
            ("trunc", lambda _r: b'HTTP/1.1 200 OK\r\nContent-Length: 99\r\nConnection: close\r\n\r\n{"code":200'),
            ("bad_json", lambda _r: _http(200, f'{{"code":200,{leak}')),
            ("html", lambda _r: _http(200, f"<html>{leak}</html>", "text/html")),
            ("empty", lambda _r: _http(200, b"", "text/plain")),
            ("nf", lambda _r: _json(500, f"object not found {leak}")),
            *[(f"h{s}", lambda _r, s=s: _http(s, leak, "text/plain")) for s in (408, 429, 500, 502, 503, 504, 599)],
            *[(f"a{c}", lambda _r, c=c: _json(c, leak)) for c in (408, 429, 500, 502)],
        ]
        for name, fn in uncertain:
            with self.subTest(case=name):
                self.srv.reset(fn)
                with self.assertRaises(TimeoutError) as cx: Uploader(self.srv.url, tok).put_bytes("/d/f", b"\x00\xff")
                self.assertTrue(isinstance(cx.exception, OSError) and str(cx.exception) == "openlist_put_unconfirmed")
                self.assertEqual(len(self.srv.reqs), 1)
        definitive = [
            ("h302", lambda _r: _http(302, leak, "text/plain", {"Location": "/o"}), "openlist_http_failed"),
            *[(f"h{s}", lambda _r, s=s: _http(s, leak, "text/plain"), "openlist_http_failed") for s in (400, 403)],
            *[(f"a{c}", lambda _r, c=c: _json(c, leak), f"openlist_api_{c}") for c in (400, 401, 403, 404)],
        ]
        for name, fn, exp in definitive:
            with self.subTest(case=name):
                self.srv.reset(fn)
                with self.assertRaises(RuntimeError) as cx: Uploader(self.srv.url, tok).put_bytes("/d/f", b"d")
                m = str(cx.exception)
                self.assertTrue(not isinstance(cx.exception, OSError) and m == exp and tok not in m and leak not in m)
                self.assertEqual(len(self.srv.reqs), 1)
        self.srv.reset(lambda _r: _http(429, "slow", "text/plain", {"Retry-After": "300"}))
        u = Uploader(self.srv.url, tok)
        for p in ("/d/1", "/d/2"):
            with self.assertRaises(TimeoutError) as cx: u.put_bytes(p, b"a")
            self.assertEqual(str(cx.exception), "openlist_put_unconfirmed")
        self.assertEqual(len(self.srv.reqs), 1)

    def test_gil_and_shared_pacing(self):  # I-42
        seen, rel, errs = threading.Event(), threading.Event(), []
        self.srv.reset(lambda _r: (seen.set(), rel.wait(5.0), _json(200))[2])
        u = Uploader(self.srv.url, "tok")
        w = threading.Thread(target=lambda: u.put_bytes("/d/s", b"abc")); w.start()
        self.assertTrue(seen.wait(5.0)); rel.set(); w.join(5.0); self.assertFalse(w.is_alive())
        self.srv.reset(lambda _r: _json(200))
        sh, bar = Uploader(self.srv.url, "tok"), threading.Barrier(2)
        def run(i):
            try: bar.wait(5.0); sh.put_bytes(f"/d/{i}", bytes([i, i + 1]))
            except BaseException as exc: errs.append(exc)
        ts = [threading.Thread(target=run, args=(i,)) for i in range(2)]
        t0 = time.monotonic()
        for t in ts: t.start()
        for t in ts: t.join(10.0); self.assertFalse(t.is_alive())
        self.assertEqual(errs, [])
        self.assertEqual({up.unquote(r["headers"]["file-path"]): r["body"] for r in self.srv.reqs}, {"/d/0": b"\x00\x01", "/d/1": b"\x01\x02"})
        self.assertGreaterEqual(time.monotonic() - t0, 0.85)

    def test_fork_safety_inv42(self):  # INV-42
        if not hasattr(os, "fork"): self.skipTest("no os.fork")
        self.srv.reset(lambda _r: _json(200))
        u = Uploader(self.srv.url, "tok"); u.put_bytes("/d/p", b"p"); del u
        pid = os.fork()
        if pid == 0:
            signal.alarm(3)
            try: Uploader(self.srv.url, "tok").put_bytes("/d/c", b"c"); os._exit(0)
            except BaseException: os._exit(2)
        self.assertEqual(os.waitpid(pid, 0)[1], 0)

if __name__ == "__main__":
    unittest.main()
