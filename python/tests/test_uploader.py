import importlib.machinery, importlib.util, json, os, pathlib, random, socket, threading, time, unittest, urllib.parse


def _load_uploader():
    try:
        from openlist_client import Uploader
        return Uploader
    except ModuleNotFoundError:
        root = pathlib.Path(__file__).resolve().parents[2]
        for profile in ("debug", "release"):
            so = root / "target" / profile / "libopenlist_client.so"
            if so.is_file():
                loader = importlib.machinery.ExtensionFileLoader("openlist_client", str(so))
                spec = importlib.util.spec_from_loader("openlist_client", loader)
                mod = importlib.util.module_from_spec(spec)
                loader.exec_module(mod)
                return mod.Uploader
        raise

Uploader = _load_uploader()

class _ScriptedServer:
    def __init__(self):
        self.handler, self.requests = (lambda _r: _json(200)), []
        self._lock, self._stop = threading.Lock(), threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0)); self._sock.listen(16); self._sock.settimeout(0.05)
        h, p = self._sock.getsockname()
        self.url = f"http://{h}:{p}"
        self._t = threading.Thread(target=self._serve, daemon=True); self._t.start()

    def reset(self, handler):
        with self._lock: self.requests.clear(); self.handler = handler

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
                hdrs = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:])}
                body, cl = bytearray(buf[end + 4:]), int(hdrs.get("content-length", "0"))
                while len(body) < cl and (ch := conn.recv(cl - len(body))): body.extend(ch)
                req = {"method": method, "target": target, "headers": hdrs, "body": bytes(body[:cl])}
                with self._lock: self.requests.append(req); fn = self.handler
                if (reply := fn(req)) is not None: conn.sendall(reply)

    def close(self):
        self._stop.set(); self._sock.close(); self._t.join(timeout=5.0)

def _http(st, body, ct="application/json", extra=None):
    raw = body.encode() if isinstance(body, str) else body
    hdrs = [f"HTTP/1.1 {st} X", f"Content-Type: {ct}", f"Content-Length: {len(raw)}", "Connection: close"]
    if extra: hdrs.extend(f"{k}: {v}" for k, v in extra.items())
    return ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + raw

def _json(code, message="success", data=None):
    return _http(200, json.dumps({"code": code, "message": message, "data": data}))


class UploaderInvariantTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = _ScriptedServer()
        cls.seed = int(os.environ.get("OPENLIST_TEST_SEED", "68402026001"))

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    # I-39, BUG-31
    def test_constructor_and_input_validation(self):
        for bad_url in ("not-a-url", "ftp://127.0.0.1:5244", "http://u:p@127.0.0.1:5244", "http://u@127.0.0.1:5244"):
            with self.assertRaises(ValueError) as ctx:
                Uploader(bad_url, "tok")
            self.assertIn(str(ctx.exception), ("invalid OpenList URL", "invalid OpenList settings"))
        for bad_tok in ("", "tok\n", "tok\r\nX: 1", "tok\0"):
            with self.assertRaises(ValueError) as ctx:
                Uploader(self.server.url, bad_tok)
            self.assertEqual(str(ctx.exception), "invalid OpenList settings")
        self.server.reset(lambda _r: _json(200))
        u = Uploader(self.server.url, "tok")
        for bad_path in ("/", "/a/../b", "/a\\b", "/a/\0b"):
            with self.assertRaises(RuntimeError) as ctx:
                u.put_bytes(bad_path, b"x")
            self.assertEqual(str(ctx.exception), "openlist_put_failed")
        for bad_data in ("not-bytes", 123):
            with self.assertRaises(TypeError):
                u.put_bytes("/dir/a", bad_data)
        self.assertEqual(len(self.server.requests), 0)

    # I-40
    def test_put_wire_contract_and_binary_fuzz(self):
        rng = random.Random(self.seed)
        cases = [
            ("", "/dir/海报 1+%23.jpg", "/dir/海报 1+%23.jpg", None, False),
            ("/openlist", "dir//sub/empty.bin", "/dir/sub/empty.bin", {"task": {"id": "t1"}}, True),
            ("", "/dir/%2e%2e/a+b#c", "/dir/%2e%2e/a+b#c", None, False),
            ("", "/dir/line\r\n.bin", "/dir/line\r\n.bin", None, True),
        ]
        for idx, (pfx, raw, norm, data_val, use_ba) in enumerate(cases):
            payload = b"" if idx == 1 else rng.randbytes(rng.choice([5, 257, 4096]))
            self.server.reset(lambda _r, d=data_val: _json(200, "success", d))
            Uploader(f"{self.server.url}{pfx}", "secret-tok").put_bytes(raw, bytearray(payload) if use_ba else payload)
            self.assertEqual(len(self.server.requests), 1, f"seed={self.seed} idx={idx}")
            r = self.server.requests[0]
            self.assertEqual((r["method"], r["target"], r["body"]), ("PUT", f"{pfx}/api/fs/put", payload))
            self.assertEqual(urllib.parse.unquote(r["headers"]["file-path"]), norm)
            for k, v in (("authorization", "secret-tok"), ("content-type", "application/octet-stream"), ("as-task", "false"), ("overwrite", "false")):
                self.assertEqual(r["headers"][k], v)

    # I-41, BUG-32
    def test_exception_partition_and_secret_freedom(self):
        tok, leak = "CANARY_TOK_999", "CANARY_BODY_888"
        uncertain = [
            ("drop", lambda _r: None),
            ("trunc200", lambda _r: b'HTTP/1.1 200 OK\r\nContent-Length: 99\r\nConnection: close\r\n\r\n{"code":200'),
            ("bad_json", lambda _r: _http(200, f'{{"code":200,{leak}')),
            ("html200", lambda _r: _http(200, f"<html>{leak}</html>", "text/html")),
            ("empty200", lambda _r: _http(200, b"", "text/plain")),
            ("http408", lambda _r: _http(408, leak, "text/plain")), ("http429", lambda _r: _http(429, leak, "text/plain")),
            ("http502", lambda _r: _http(502, leak, "text/plain")), ("http503", lambda _r: _http(503, leak, "text/plain")),
            ("api408", lambda _r: _json(408, leak)), ("api429", lambda _r: _json(429, leak)),
            ("api500", lambda _r: _json(500, leak)), ("api_nf", lambda _r: _json(500, f"object not found {leak}")),
        ]
        for name, fn in uncertain:
            with self.subTest(case=name):
                self.server.reset(fn)
                with self.assertRaises(TimeoutError) as ctx:
                    Uploader(self.server.url, tok).put_bytes("/d/f.bin", b"\x00\xff")
                self.assertTrue(isinstance(ctx.exception, OSError) and str(ctx.exception) == "openlist_put_unconfirmed")
                self.assertEqual(len(self.server.requests), 1)
        definitive = [
            ("http302", lambda _r: _http(302, leak, "text/plain", {"Location": "/other"}), "openlist_http_failed"),
            ("http400", lambda _r: _http(400, leak, "text/plain"), "openlist_http_failed"),
            ("http403", lambda _r: _http(403, leak, "text/plain"), "openlist_http_failed"),
            ("api400", lambda _r: _json(400, leak), "openlist_api_400"),
            ("api401", lambda _r: _json(401, leak), "openlist_api_401"),
            ("api403", lambda _r: _json(403, leak), "openlist_api_403"),
        ]
        for name, fn, expected in definitive:
            with self.subTest(case=name):
                self.server.reset(fn)
                with self.assertRaises(RuntimeError) as ctx:
                    Uploader(self.server.url, tok).put_bytes("/d/f.bin", b"data")
                msg = str(ctx.exception)
                self.assertTrue(not isinstance(ctx.exception, OSError) and msg == expected and tok not in msg and leak not in msg)
                self.assertEqual(len(self.server.requests), 1)
        self.server.reset(lambda _r: _http(429, "slow", "text/plain", {"Retry-After": "300"}))
        u = Uploader(self.server.url, tok)
        for p in ("/d/1.bin", "/d/2.bin"):
            with self.assertRaises(TimeoutError) as ctx:
                u.put_bytes(p, b"a")
            self.assertEqual(str(ctx.exception), "openlist_put_unconfirmed")
        self.assertEqual(len(self.server.requests), 1)

    # I-42
    def test_gil_release_and_shared_thread_pacing(self):
        seen, release, errors = threading.Event(), threading.Event(), []
        self.server.reset(lambda _r: (seen.set(), release.wait(5.0), _json(200))[2])
        u = Uploader(self.server.url, "tok")
        w = threading.Thread(target=lambda: u.put_bytes("/d/slow.bin", b"abc"))
        w.start()
        self.assertTrue(seen.wait(5.0), "GIL not released")
        release.set()
        w.join(5.0)
        self.assertFalse(w.is_alive())

        self.server.reset(lambda _r: _json(200))
        shared, barrier = Uploader(self.server.url, "tok"), threading.Barrier(2)
        def run(i):
            try:
                barrier.wait(5.0)
                shared.put_bytes(f"/d/{i}.bin", bytes([i, i + 1]))
            except BaseException as exc:
                errors.append(exc)
        ts = [threading.Thread(target=run, args=(i,)) for i in range(2)]
        t0 = time.monotonic()
        for t in ts: t.start()
        for t in ts: t.join(10.0); self.assertFalse(t.is_alive())
        elapsed = time.monotonic() - t0
        self.assertEqual(errors, [])
        self.assertEqual({urllib.parse.unquote(r["headers"]["file-path"]): r["body"] for r in self.server.requests},
                         {"/d/0.bin": b"\x00\x01", "/d/1.bin": b"\x01\x02"})
        self.assertGreaterEqual(elapsed, 0.85, f"elapsed={elapsed:.3f}s")


if __name__ == "__main__":
    unittest.main()
