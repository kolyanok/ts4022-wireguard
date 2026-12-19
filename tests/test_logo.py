"""Offline tests for the logo sender. A local socket pair is simulated."""
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import socket
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location("ts4022_logo", Path(__file__).resolve().parents[1] / "logo.py")
logo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(logo)


class LogoTests(unittest.TestCase):
    def test_modes(self):
        with patch.object(logo.setup, "read_checked", return_value=b"abc"), \
             patch.object(logo.setup, "local_ipv4", return_value="192.168.0.20"), \
             patch.object(socket, "socket") as factory, patch.object(logo, "send_once") as send:
            listener = factory.return_value.__enter__.return_value
            listener.getsockname.return_value = ("192.168.0.20", 45678)
            for opt, mode in [([], "both"), (["--undo"], "undo"), (["--header-only"], "header"), (["--login-only"], "login")]:
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    logo.main(opt)
                self.assertIn("./app " + mode + ")", output.getvalue())
                self.assertIn("LOGO_OFF" if mode == "undo" else "LOGO_OK", output.getvalue())
                send.assert_called_with(listener, b"abc")

    def test_mutually_exclusive(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            logo.main(["--login-only", "--undo"])

    def test_dry_run_offline(self):
        with patch.object(logo.setup, "local_ipv4", side_effect=AssertionError), \
             patch.object(socket, "socket", side_effect=AssertionError), \
             patch.object(Path, "read_bytes", return_value=b"abc"), \
             patch.object(logo, "LOGO_SHA256", hashlib.sha256(b"abc").hexdigest()), \
             contextlib.redirect_stdout(io.StringIO()):
            logo.main(["--dry-run"])
            logo.main(["--undo", "--dry-run"])

    def test_reject_corruption(self):
        with patch.object(Path, "read_bytes", return_value=b"corrupt"), \
             patch.object(logo.setup, "local_ipv4", side_effect=AssertionError), self.assertRaises(ValueError):
            logo.main([])

    def test_command(self):
        c = logo.command("192.168.0.20", 47280, b"abc", "both")
        self.assertLess(len(c), 512)
        for text in ("umask 077", " /run tmpfs ", "n<28672", "head -c 3", "900150983cd24fb0d6963f7d28e17f72", "md5sum -c", "trap ", " EXIT"):
            self.assertIn(text, c)
        self.assertNotIn("/var/config", c)
        self.assertNotEqual(c, logo.command("192.168.0.20", 47280, b"abc", "both"))

    def test_wrong_parameters(self):
        for ip, port, mode in [("192.168.1.7", 32000, "login"), ("192.168.0.20", 0, "header"),
                               ("192.168.0.20", 32000, "undo x"), ("192.168.0.1", 32000, "undo")]:
            with self.assertRaises(ValueError):
                logo.command(ip, port, b"abc", mode)

    def test_only_router(self):
        listener, other, correct = MagicMock(), MagicMock(), MagicMock()
        listener.accept.side_effect = [(other, ("192.168.0.8", 4000)), (correct, ("192.168.0.1", 6000))]
        logo.send_once(listener, b"abc")
        other.sendall.assert_not_called()
        correct.sendall.assert_called_once_with(b"abc")

    def test_timeout(self):
        with self.assertRaises(socket.timeout):
            logo.send_once(MagicMock(), b"abc", 0)
