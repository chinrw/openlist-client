import importlib.machinery
import importlib.util
import json
import pathlib
import socket
import threading
import time
import unittest
import urllib.parse


def _load_uploader():
    try:
        from openlist_client import Uploader

        return Uploader
    except ModuleNotFoundError:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        for profile in ("debug", "release"):
            candidate = repo_root / "target" / profile / "libopenlist_client.so"
            if candidate.is_file():
                loader = importlib.machinery.ExtensionFileLoader(
                    "openlist_client", str(candidate)
                )
                spec = importlib.util.spec_from_loader("openlist_client", loader)
                assert spec is not None
                module = importlib.util.module_from_spec(spec)
                loader.exec_module(module)
                return module.Uploader
        raise


Uploader = _load_uploader()


class _FakePutServer:
    """In-process TCP server for OpenList PUT uploads and transport faults."""

    def __init__(self, handler):
        self._handler = handler
        self.requests = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.05)
        host, port = self._sock.getsockname()
        self.url = f"http://{host}:{port}"
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(5.0)
                request = _read_http_request(conn)
                if request is None:
                    continue
                with self._lock:
                    self.requests.append(request)
                response = self._handler(request)
                if response is not None:
                    conn.sendall(response)

    def close(self):
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=5.0)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


def _read_http_request(conn):
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf.extend(chunk)
    header_end = buf.index(b"\r\n\r\n")
    head = bytes(buf[:header_end]).decode("iso-8859-1")
    body = bytearray(buf[header_end + 4 :])

    lines = head.split("\r\n")
    method, target, _ = lines[0].split(" ", 2)
    headers = {}
    for line in lines[1:]:
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()

    content_length = int(headers.get("content-length", "0"))
    while len(body) < content_length:
        chunk = conn.recv(content_length - len(body))
        if not chunk:
            break
        body.extend(chunk)

    return {
        "method": method,
        "target": target,
        "headers": headers,
        "body": bytes(body[:content_length]),
    }


def _http_response(status, reason, body, content_type="application/json", extra_headers=None):
    if isinstance(body, str):
        body = body.encode("utf-8")
    headers = [
        f"HTTP/1.1 {status} {reason}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    if extra_headers:
        for key, value in extra_headers.items():
            headers.append(f"{key}: {value}")
    return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body


def _json_response(code, message="success", data=None):
    payload = json.dumps({"code": code, "message": message, "data": data})
    return _http_response(200, "OK", payload)


class UploaderTest(unittest.TestCase):
    def test_put_bytes_sends_expected_headers_path_and_binary_body(self):
        payload = bytes([0, 255, 128, 1, 2])
        remote_path = "/dir/海报 1+%23.jpg"

        with _FakePutServer(lambda _req: _json_response(200)) as server:
            uploader = Uploader(server.url, "secret-token")
            uploader.put_bytes(remote_path, payload)

        self.assertEqual(len(server.requests), 1)
        req = server.requests[0]
        self.assertEqual(req["method"], "PUT")
        self.assertEqual(req["target"], "/api/fs/put")
        self.assertEqual(req["headers"]["authorization"], "secret-token")
        self.assertEqual(req["headers"]["content-type"], "application/octet-stream")
        self.assertEqual(req["headers"]["as-task"], "false")
        self.assertEqual(req["headers"]["overwrite"], "false")
        self.assertEqual(urllib.parse.unquote(req["headers"]["file-path"]), remote_path)
        self.assertEqual(req["body"], payload)

    def test_uncertain_outcomes_raise_timeout_error_and_send_only_one_put(self):
        cases = [
            ("dropped_connection", lambda _req: None),
            (
                "truncated_reply",
                lambda _req: (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: 100\r\n"
                    b"Connection: close\r\n\r\n"
                    b'{"code":200'
                ),
            ),
            ("http_408", lambda _req: _http_response(408, "Request Timeout", "timeout", "text/plain")),
            ("http_429", lambda _req: _http_response(429, "Too Many Requests", "slow down", "text/plain")),
            ("http_502", lambda _req: _http_response(502, "Bad Gateway", "bad gateway", "text/plain")),
            ("http_503", lambda _req: _http_response(503, "Service Unavailable", "busy", "text/plain")),
            ("api_408", lambda _req: _json_response(408, "request timeout")),
            ("api_429", lambda _req: _json_response(429, "too many requests")),
            ("api_500", lambda _req: _json_response(500, "upstream error")),
            ("api_not_found", lambda _req: _json_response(500, "failed put: object not found")),
        ]

        for name, handler in cases:
            with self.subTest(case=name):
                with _FakePutServer(handler) as server:
                    uploader = Uploader(server.url, "secret-token")
                    with self.assertRaises(TimeoutError) as ctx:
                        uploader.put_bytes("/dir/file.bin", b"\x00\xff\x80")
                    self.assertIsInstance(ctx.exception, OSError)
                    self.assertEqual(str(ctx.exception), "openlist_put_unconfirmed")
                self.assertEqual(
                    len(server.requests),
                    1,
                    f"{name}: uncertain PUT must be sent exactly once",
                )

    def test_over_budget_cooldown_fails_without_sending_second_put(self):
        def handler(_req):
            return _http_response(
                429,
                "Too Many Requests",
                "slow down",
                "text/plain",
                extra_headers={"Retry-After": "300"},
            )

        with _FakePutServer(handler) as server:
            uploader = Uploader(server.url, "secret-token")
            with self.assertRaises(TimeoutError) as first:
                uploader.put_bytes("/dir/first.bin", b"a")
            self.assertEqual(str(first.exception), "openlist_put_unconfirmed")

            with self.assertRaises(TimeoutError) as second:
                uploader.put_bytes("/dir/second.bin", b"b")
            self.assertEqual(str(second.exception), "openlist_put_unconfirmed")

        self.assertEqual(len(server.requests), 1)

    def test_definitive_rejections_raise_runtime_error_without_retrying(self):
        cases = [
            ("http_403", lambda _req: _http_response(403, "Forbidden", "denied", "text/plain"), "openlist_http_failed"),
            ("api_401", lambda _req: _json_response(401, "token is expired"), "openlist_api_401"),
            ("api_403", lambda _req: _json_response(403, "forbidden"), "openlist_api_403"),
        ]

        for name, handler, expected_msg in cases:
            with self.subTest(case=name):
                with _FakePutServer(handler) as server:
                    uploader = Uploader(server.url, "secret-token")
                    with self.assertRaises(RuntimeError) as ctx:
                        uploader.put_bytes("/dir/file.bin", b"data")
                    self.assertNotIsInstance(ctx.exception, OSError)
                    self.assertEqual(str(ctx.exception), expected_msg)
                self.assertEqual(len(server.requests), 1)

    def test_invalid_paths_fail_before_network_and_invalid_config_raises_value_error(self):
        with self.assertRaises(ValueError):
            Uploader("not-a-url", "secret-token")
        with self.assertRaises(ValueError):
            Uploader("ftp://127.0.0.1:5244", "secret-token")
        with self.assertRaises(ValueError):
            Uploader("http://127.0.0.1:5244", "")

        with _FakePutServer(lambda _req: _json_response(200)) as server:
            uploader = Uploader(server.url, "secret-token")
            for bad_path in ("/", "/a/../b"):
                with self.assertRaises(RuntimeError) as ctx:
                    uploader.put_bytes(bad_path, b"data")
                self.assertEqual(str(ctx.exception), "openlist_put_failed")
        self.assertEqual(len(server.requests), 0)

    def test_put_bytes_releases_gil_while_waiting_for_reply(self):
        seen = threading.Event()
        release = threading.Event()
        errors = []

        def handler(_req):
            seen.set()
            release.wait(timeout=5.0)
            return _json_response(200)

        with _FakePutServer(handler) as server:
            uploader = Uploader(server.url, "secret-token")

            def run_upload():
                try:
                    uploader.put_bytes("/dir/slow.bin", b"abc")
                except BaseException as exc:  # pragma: no cover - surfaced below
                    errors.append(exc)

            worker = threading.Thread(target=run_upload)
            worker.start()
            self.assertTrue(seen.wait(timeout=5.0), "server did not receive PUT while GIL held")
            release.set()
            worker.join(timeout=5.0)
            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
        self.assertEqual(len(server.requests), 1)

    def test_malformed_and_html_200_responses_raise_timeout_error_and_send_only_one_put(self):
        cases = [
            ("malformed_json_200", lambda _req: _http_response(200, "OK", b'{"code":200,')),
            (
                "html_200",
                lambda _req: _http_response(200, "OK", "<html>proxy ok</html>", "text/html"),
            ),
            ("empty_body_200", lambda _req: _http_response(200, "OK", b"", "text/plain")),
        ]

        for name, handler in cases:
            with self.subTest(case=name):
                with _FakePutServer(handler) as server:
                    uploader = Uploader(server.url, "secret-token")
                    with self.assertRaises(TimeoutError) as ctx:
                        uploader.put_bytes("/dir/file.bin", b"\x01\x02")
                    self.assertIsInstance(ctx.exception, OSError)
                    self.assertEqual(str(ctx.exception), "openlist_put_unconfirmed")
                self.assertEqual(
                    len(server.requests),
                    1,
                    f"{name}: protocol error on PUT must not retry",
                )

    def test_invalid_token_headers_and_url_credentials_raise_value_error(self):
        bad_configs = [
            ("token_newline", "http://127.0.0.1:5244", "secret-token\n"),
            ("token_crlf", "http://127.0.0.1:5244", "secret\r\nX-Inject: 1"),
            ("url_user_pass", "http://user:pass@127.0.0.1:5244", "secret-token"),
            ("url_user_only", "http://user@127.0.0.1:5244", "secret-token"),
        ]
        for name, url, token in bad_configs:
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    Uploader(url, token)

    def test_redirect_302_is_not_followed_and_raises_runtime_error(self):
        def handler(_req):
            return _http_response(
                302,
                "Found",
                "",
                "text/plain",
                extra_headers={"Location": "/other"},
            )

        with _FakePutServer(handler) as server:
            uploader = Uploader(server.url, "secret-token")
            with self.assertRaises(RuntimeError) as ctx:
                uploader.put_bytes("/dir/file.bin", b"data")
            self.assertNotIsInstance(ctx.exception, OSError)
            self.assertEqual(str(ctx.exception), "openlist_http_failed")
        self.assertEqual(len(server.requests), 1)

    def test_empty_payload_non_null_data_base_path_prefix_and_path_normalization(self):
        with _FakePutServer(
            lambda _req: _json_response(200, "success", {"task": {"id": "t1"}})
        ) as server:
            uploader = Uploader(f"{server.url}/openlist", "secret-token")
            uploader.put_bytes("dir//sub/empty.bin", b"")

        self.assertEqual(len(server.requests), 1)
        req = server.requests[0]
        self.assertEqual(req["method"], "PUT")
        self.assertEqual(req["target"], "/openlist/api/fs/put")
        self.assertEqual(
            urllib.parse.unquote(req["headers"]["file-path"]),
            "/dir/sub/empty.bin",
        )
        self.assertEqual(req["body"], b"")

    def test_concurrent_multithreaded_puts_share_uploader_and_pacing(self):
        errors = []
        with _FakePutServer(lambda _req: _json_response(200)) as server:
            uploader = Uploader(server.url, "secret-token")
            barrier = threading.Barrier(2)

            def run_upload(index):
                try:
                    barrier.wait(timeout=5.0)
                    uploader.put_bytes(f"/dir/{index}.bin", bytes([index, index + 1]))
                except BaseException as exc:  # pragma: no cover - surfaced below
                    errors.append(exc)

            threads = [threading.Thread(target=run_upload, args=(i,)) for i in range(2)]
            started = time.monotonic()
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
                self.assertFalse(t.is_alive())
            elapsed = time.monotonic() - started

        self.assertEqual(errors, [])
        self.assertEqual(len(server.requests), 2)
        seen = {
            urllib.parse.unquote(req["headers"]["file-path"]): req["body"]
            for req in server.requests
        }
        self.assertEqual(
            seen,
            {"/dir/0.bin": b"\x00\x01", "/dir/1.bin": b"\x01\x02"},
        )
        self.assertGreaterEqual(
            elapsed,
            0.85,
            f"shared Uploader should pace concurrent PUTs at ~1/s, elapsed={elapsed:.3f}s",
        )


if __name__ == "__main__":
    unittest.main()
