import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from json import dumps
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch

from authcorrelator import launch


class LaunchTests(unittest.TestCase):
    def test_repeat_opens_existing_instance(self):
        with (patch.object(launch, "can_bind", return_value=False),
              patch.object(launch, "instance_pid", return_value=42),
              patch.object(launch, "http_ready", side_effect=[False, True]) as health,
              patch.object(launch, "open_browser") as browser,
              patch.object(launch, "sleep"),
              redirect_stdout(io.StringIO())):
            self.assertEqual(launch.main(["--port", "8766"]), 0)
            self.assertEqual(health.call_count, 2)
            browser.assert_called_once_with("http://127.0.0.1:8766")

    def test_linux_listener_checks_socket_owner_and_project(self):
        with TemporaryDirectory() as temporary:
            proc = Path(temporary)
            (proc / "net").mkdir()
            (proc / "net/tcp").write_text(
                " header\n 0: 0100007F:223D 00000000:0000 0A 0:0 0:0 0 1000 0 6789\n",
                encoding="ascii",
            )
            process = proc / "42"
            (process / "fd").mkdir(parents=True)
            (process / "fd/4").touch()
            (process / "cmdline").write_bytes(b"python\0-X\0utf8\0-m\0authcorrelator.launch\0")
            with (patch.object(Path, "resolve", lambda path, *args, **kwargs:
                               launch.ROOT if path == process / "cwd" else path),
                  patch.object(launch.os, "readlink") as readlink):
                readlink.return_value = "socket:[6789]"
                self.assertEqual(launch.linux_listener_pid(8765, proc), 42)
                readlink.return_value = "socket:[9999]"
                self.assertIsNone(launch.linux_listener_pid(8765, proc))

    def test_linux_uses_streamlit_cli_with_fixed_address(self):
        from streamlit.web import cli

        with patch.object(launch.sys, "platform", "linux"), patch.object(cli, "main") as streamlit:
            launch.run_streamlit(8877)
        args = streamlit.call_args.kwargs["args"]
        self.assertEqual(args[:8], [
            "run", "app.py", "--server.address", "127.0.0.1",
            "--server.port", "8877", "--server.headless", "true",
        ])

    def test_foreign_listener_is_preserved(self):
        class ForeignHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = dumps({**launch.IDENTITY, "project": "other checkout", "pid": 42}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        with ThreadingHTTPServer((launch.HOST, 0), ForeignHandler) as foreign:
            worker = Thread(target=foreign.serve_forever, daemon=True)
            worker.start()
            port = foreign.server_port
            try:
                with patch.object(launch, "open_browser") as browser, redirect_stderr(io.StringIO()) as error:
                    self.assertEqual(launch.main(["--port", str(port)]), 1)
                    browser.assert_not_called()
                self.assertIn(str(port), error.getvalue())
                self.assertFalse(launch.can_bind(port))
            finally:
                foreign.shutdown()
                worker.join()
