"""Offline Mac client tests. Generated keys, synthetic DNS/TLS, no router access."""

import base64
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch, MagicMock

spec = importlib.util.spec_from_file_location("wg_setup", Path(__file__).resolve().parents[1] / "setup.py")
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)


def fresh_key():
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def fixture():
    return f"""[Interface]
PrivateKey = {fresh_key()}
Address = 10.77.0.2/24, fd00::12/128
DNS = 10.77.0.1
MTU = 1320
[Peer]
PublicKey = {fresh_key()}
PresharedKey = {fresh_key()}
Endpoint = 198.51.100.7:51820
AllowedIPs = 0.0.0.0/0, ::/0
"""


class ProfileTests(unittest.TestCase):
    def test_no_routes_by_default(self):
        f = fixture()
        p, notes = s.load_profile(f)
        self.assertEqual(p["Address"], "10.77.0.2")
        self.assertEqual(p["Endpoint"], "198.51.100.7:51820")
        self.assertEqual(p["EndpointHost"], "")
        self.assertEqual(p["Keep"], 25)
        self.assertEqual(p["Routes"], [])
        self.assertFalse(p["Install"])
        self.assertFalse(p["Update"])
        self.assertTrue(notes)
        self.assertRegex(p["Nonce"], r"^[a-f0-9]{32}$")
        self.assertNotEqual(p["Nonce"], s.load_profile(f)[0]["Nonce"])
        self.assertIn(p["Key"], f)
        self.assertIn(p["PeerKey"], f)
        self.assertIn(p["PSK"], f)
        self.assertEqual(set(p), set("Key PeerKey PSK Address Endpoint EndpointHost Keep Routes Install "
                                     "Update ModuleSHA256 ServiceSHA256 Nonce".split()))
        self.assertEqual(json.loads(s.pack(p)), p)

    def test_optional_psk(self):
        f = re.sub(r"PresharedKey = .*", "", fixture())
        self.assertIsNone(s.load_profile(f)[0]["PSK"])

    def test_install(self):
        p, _ = s.load_profile(fixture(), ["192.168.228.0/24", "10.9.0.1"], install=True)
        self.assertIs(p["Install"], True)
        self.assertIs(p["Update"], False)
        self.assertEqual(p["Routes"], ["192.168.228.0/24", "10.9.0.1/32"])

    def test_update(self):
        p, _ = s.load_profile(fixture(), ["10.9.1.2"], update=True)
        self.assertIs(p["Update"], True)
        self.assertIs(p["Install"], False)
        self.assertEqual(p["Routes"], ["10.9.1.2/32"])
        with self.assertRaises(ValueError):
            s.load_profile(fixture(), install=True, update=True)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            s.main(["--install", "--update", "client.conf"])

    def test_keepalive(self):
        for value, expected in (("off", 25), ("0", 25), ("1", 1), ("120", 120)):
            self.assertEqual(s.load_profile(fixture() + f"PersistentKeepalive = {value}\n")[0]["Keep"], expected)
        for value in ["121", "-1", "1.5", "offx", "1234567890"]:
            with self.assertRaises(ValueError):
                s.load_profile(fixture() + f"PersistentKeepalive = {value}\n")

    def test_required_fields(self):
        for field in ["Endpoint", "PrivateKey", "PublicKey", "AllowedIPs", "Address"]:
            with self.assertRaises(ValueError):
                s.load_profile(re.sub(rf"{field} = .*", "", fixture()))

    def test_unsupported_profile(self):
        for tail in ["[Peer]", "Jmin = 5", "PostUp = whoami", "PostDown = false",
                     "PublicKey = duplicate", "Unknown = 1"]:
            with self.assertRaises(ValueError):
                s.load_profile(fixture() + tail)

    def test_no_key_output(self):
        for value in [fresh_key() + "!", "super-secret-invalid", "A" * 43 + "="]:
            with self.assertRaises(ValueError) as error:
                s.load_profile(re.sub(r"PrivateKey = .*", "PrivateKey = " + value, fixture()))
            self.assertNotIn(value, str(error.exception))

    def test_address_conflict(self):
        for addr in ["192.168.0.11", "0.0.0.0", "127.1.1.1", "169.254.3.4", "198.51.100.7",
                     "224.0.0.1", "240.0.0.1", "10.0.0.2,10.0.0.3"]:
            with self.assertRaises(ValueError):
                s.load_profile(fixture().replace("10.77.0.2", addr))

    def test_permitted_subnet_contains_client(self):
        p, _ = s.load_profile(fixture(), ["10.77.0.0/24"])
        self.assertEqual(p["Routes"], ["10.77.0.0/24"])

    def test_bad_routes(self):
        values = ["192.168.0.23", "192.168.0.0/16", "10.77.0.2", "10.77.0.2/31",
                  "198.51.100.0/24", "198.51.100.7", "192.168.228.1/24", "224.0.0.1",
                  "0.0.0.0/0", "0.1.0.0/16", "10.128.0.0/15", "127.0.0.1",
                  "169.254.1.2", "240.0.0.1", "ff00::1", "example.org", "10.10.1.1;true"]
        for value in values:
            with self.subTest(route=value), self.assertRaises(ValueError):
                s.load_profile(fixture(), [value])

    def test_subsets_and_mask_limits(self):
        f = fixture().replace("0.0.0.0/0", "192.168.228.0/24")
        for value in ["192.168.0.0/16", "10.0.0.4", "192.168.229.0/24", "192.168.228.0/23"]:
            with self.assertRaises(ValueError):
                s.load_profile(f, [value])
        p, _ = s.load_profile(f, ["192.168.228.1", "192.168.228.128/25"])
        self.assertEqual(p["Routes"], ["192.168.228.1/32", "192.168.228.128/25"])
        p, _ = s.load_profile(fixture(), ["10.222.0.0/16"])
        self.assertEqual(p["Routes"], ["10.222.0.0/16"])

    def test_routes_cover_multiple_allowedips(self):
        f = fixture().replace("0.0.0.0/0", "192.168.228.0/25") + "AllowedIPs = 192.168.228.128/25\n"
        self.assertEqual(s.load_profile(f, ["192.168.228.0/24"])[0]["Routes"], ["192.168.228.0/24"])

    def test_routes_conflicts_and_limit(self):
        for selection in [["10.8.0.1", "10.8.0.1/32"], ["10.8.0.1", "10.8.0.0/24"],
                          [f"10.8.0.{i}" for i in range(9)]]:
            with self.assertRaises(ValueError):
                s.load_profile(fixture(), selection)
        self.assertEqual(len(s.load_profile(fixture(), [f"10.8.0.{i}" for i in range(8)])[0]["Routes"]), 8)

    def test_domain(self):
        f = fixture().replace("198.51.100.7", "VPN.Example.org")
        with patch.object(socket, "getaddrinfo", return_value=[(2, 2, 17, "", ("203.0.113.4", 51820))]):
            p, _ = s.load_profile(f)
            self.assertEqual(p["Endpoint"], "203.0.113.4:51820")
            self.assertEqual(p["EndpointHost"], "vpn.example.org")
            with self.assertRaises(ValueError):
                s.load_profile(f, ["203.0.113.0/24"])
        with patch.object(socket, "getaddrinfo", side_effect=socket.gaierror()):
            with self.assertRaises(ValueError):
                s.load_profile(f)

    def test_bad_endpoint(self):
        for ep in ["[::1]:500", "192.168.0.9:51820", "10.77.0.2:333", "127.0.0.1:1",
                   "10.123.0.1:0", "example.org:70000", "a..b:2", "256.0.0.3:334", "a-:1"]:
            with self.assertRaises(ValueError):
                s.load_profile(fixture().replace("198.51.100.7:51820", ep), resolve=False)

    def test_no_dns_payload_never_sent(self):
        f = fixture().replace("198.51.100.7", "vpn.example.org")
        with patch.object(socket, "getaddrinfo") as dns:
            p, _ = s.load_profile(f, resolve=False)
            dns.assert_not_called()
        with self.assertRaises(ValueError):
            s.pack(p)


class TransferTests(unittest.TestCase):
    def test_cli_dry_run(self):
        f = fixture().replace("198.51.100.7", "vpn.example.org")
        with tempfile.TemporaryDirectory() as path:
            config = Path(path) / "client.conf"
            config.write_text(f, encoding="utf-8-sig")
            with patch.object(s, "read_checked", return_value=b"fixture") as checks, \
                    patch.object(s, "local_ipv4") as lan, patch.object(s, "serve") as serve, \
                    patch.object(socket, "getaddrinfo") as dns, contextlib.redirect_stdout(io.StringIO()) as capture:
                result = s.main([str(config), "--route", "192.168.228.0/24", "--update", "--dry-run"])
            self.assertEqual(result, 0)
            self.assertEqual(checks.call_count, 3)
            for mock in (lan, serve, dns):
                mock.assert_not_called()
            self.assertIn("192.168.228.0/24", capture.getvalue())
            for line in f.splitlines():
                if "Key = " in line:
                    self.assertNotIn(line.split("Key = ")[1], capture.getvalue())

    def test_integrity(self):
        with tempfile.TemporaryDirectory() as path:
            file = Path(path) / "synthetic"
            file.write_bytes(b"verified")
            expected = hashlib.sha256(file.read_bytes()).hexdigest()
            self.assertEqual(s.read_checked(file, expected), b"verified")
            file.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                s.read_checked(file, expected)

    def test_command(self):
        p, _ = s.load_profile(fixture(), ["192.168.228.0/24"], install=True)
        payload = s.pack(p)
        args = ("192.168.0.222", 65111, 65112, b"test", payload)
        line = s.command(*args)
        self.assertNotEqual(line, s.command(*args))
        self.assertLess(len(line), 500)
        self.assertIn("/run/tswgsetup.", line)
        self.assertIn("28672", line)
        self.assertIn(hashlib.sha256(payload).hexdigest(), line)
        self.assertIn(hashlib.md5(args[3]).hexdigest(), line)
        for field in ("Key", "PeerKey", "PSK", "Address", "Endpoint"):
            self.assertNotIn(p[field], line)
        subprocess.run(["sh", "-n", "-c", line], check=True, timeout=2)

    def send(self, pin=None, reply=b"OK\n"):
        certificate = b"synthetic test only"
        expected = base64.urlsafe_b64encode(hashlib.sha256(certificate).digest()).decode().rstrip("=")
        payload = s.pack(s.load_profile(fixture(), update=True)[0])
        data = (payload, b"test module", b"test service")
        with patch.object(ssl, "SSLContext") as ctx:
            self.link = ctx.return_value.wrap_socket.return_value.__enter__.return_value
            self.link.getpeercert.return_value = certificate
            self.link.recv.side_effect = [bytes([v]) for v in reply] + [b""]
            s.transmit(MagicMock(), *data, read_pin=lambda _: pin if pin is not None else expected)
        return data

    def test_framing(self):
        frames = self.send()
        self.assertEqual(self.link.sendall.call_count, 6)
        wire = b"".join(call.args[0] for call in self.link.sendall.call_args_list)
        self.assertEqual(wire, b"".join(struct.pack("!I", len(data)) + data for data in frames))

    def test_wrong_pin(self):
        for pin in ["", "A" * 43, "1234"]:
            with self.assertRaises(ValueError):
                self.send(pin=pin)
            self.link.sendall.assert_not_called()

    def test_bad_ack(self):
        for reply in [b"NO\n", b"OK", b""]:
            with self.assertRaises(ValueError):
                self.send(reply=reply)


if __name__ == "__main__":
    unittest.main()
