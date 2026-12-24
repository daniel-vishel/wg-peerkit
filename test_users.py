"""Unit tests use temporary files and a simulated WireGuard interface."""
import base64
import contextlib
import configparser
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


loader = SourceFileLoader("users", str(Path(__file__).with_name("wg-peerkit")))
users = module_from_spec(spec_from_loader("users", loader))
loader.exec_module(users)


def sample(n):
    return base64.b64encode(bytes([n]) * 32).decode()


class Enrollment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        (self.folder / "settings.json").write_text('{"interface":"wg-test","endpoint":"vpn.example.org","dns":"10.90.0.1"}')
        self.live = {}
        self.qr = None
        self.seed = 10
        self.addr = "10.90.0.1"
        self.fail = False
        limits = patch.object(users.resource, "setrlimit")
        self.set_limit = limits.start()
        self.addCleanup(limits.stop)
        for mock in (patch.object(users, "DIR", self.folder),
                     patch.object(users, "run", self.fake_run),
                     patch("shutil.get_terminal_size", return_value=os.terminal_size((120, 55))),
                     patch.object(users, "deliver"), patch("sys.stdin.isatty", return_value=True),
                     patch("sys.stdout.isatty", return_value=True)):
            mock.start()
            self.addCleanup(mock.stop)

    def fake_run(self, *args, data=None):
        if args == (users.IP, "-j", "-4", "addr", "show", "dev", "wg-test"):
            return json.dumps([{"addr_info": [{"local": self.addr, "prefixlen": 24}]}])
        if args[:2] == (users.QR, "-t"):
            self.qr = data
            return "QR"
        self.assertEqual(args[0], users.WG)
        if args[1] == "genkey":
            self.seed += 2
            return sample(self.seed)
        if args[1] == "pubkey":
            self.assertEqual(args, (users.WG, "pubkey"))
            self.assertEqual(data, sample(self.seed) + "\n")
            return sample(self.seed + 1)
        self.assertEqual(args[2], "wg-test")
        if args[1] == "show":
            return {"public-key": sample(3), "listen-port": "40000",
                    "allowed-ips": "\n".join(f"{k}\t{v}" for k, v in self.live.items())}[args[3]]
        self.assertEqual(args[1:4], ("set", "wg-test", "peer"))
        if self.fail:
            raise subprocess.CalledProcessError(1, args)
        if args[5] == "remove":
            self.live.pop(args[4], None)
        else:
            self.assertEqual(args[5], "allowed-ips")
            self.live[args[4]] = args[6]
        return ""

    def add(self, name):
        with patch("builtins.input", side_effect=AssertionError("Unexpected input prompt")):
            users.add(name)

    def test_lifecycle(self):
        def verify_before_scan(ip, image, files):
            self.assertEqual(files, {})
            self.assertEqual(self.live, {sample(13): "10.90.0.2/32"})
            self.assertEqual(users.load(users.settings())["one"], (ip, sample(13)))
            self.assertEqual(image, "QR")

        users.deliver.side_effect = verify_before_scan
        self.add("one")
        users.deliver.side_effect = None
        self.assertIn("PrivateKey = " + sample(12), self.qr)
        self.assertIn("PublicKey = " + sample(3), self.qr)
        self.assertIn("Address = 10.90.0.2/32", self.qr)
        self.assertIn("Endpoint = vpn.example.org:40000", self.qr)
        self.assertIn("DNS = 10.90.0.1", self.qr)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", self.qr)
        self.add("two")
        self.assertIn("PrivateKey = " + sample(14), self.qr)
        self.assertEqual(self.live, {sample(13): "10.90.0.2/32", sample(15): "10.90.0.3/32"})
        files = "".join(p.read_text() for p in self.folder.iterdir())
        for secret in (sample(12), sample(14), "PrivateKey"):
            self.assertNotIn(secret, files)
        with patch("builtins.input", return_value="one"):
            users.revoke("one")
        self.assertEqual(self.live, {sample(15): "10.90.0.3/32"})
        self.live.clear()
        users.restore("wg-test")
        self.assertEqual(self.live, {sample(15): "10.90.0.3/32"})
        self.add("three")
        self.assertEqual(self.live[sample(17)], "10.90.0.2/32")

    def test_reject(self):
        for bad in (sample(0), "bad"):
            with self.assertRaises(ValueError):
                users.key(bad)
        with patch.object(users, "render", return_value=(sample(3), "QR", {})), self.assertRaises(ValueError):
            self.add("phone")
        self.assertFalse(users.load(users.settings()))
        self.add("phone")
        with self.assertRaises(ValueError):
            self.add("phone")
        self.seed = 10
        with self.assertRaises(ValueError):
            self.add("another")
        with patch("builtins.input", return_value="different"), self.assertRaises(ValueError):
            users.revoke("phone")
        self.assertEqual(self.live, {sample(13): "10.90.0.2/32"})

    def test_isolation(self):
        with self.assertRaises(ValueError):
            users.device("../other")
        self.addr = "192.0.2.1"
        with self.assertRaises(ValueError):
            self.add("bad")
        self.addr = "10.90.0.1"
        self.live[sample(4)] = "10.90.0.2/32"
        with self.assertRaises(ValueError):
            self.add("bad")
        users.deliver.assert_not_called()

    def test_interface_binding(self):
        self.add("phone")
        self.live.clear()
        with self.assertRaises(ValueError):
            users.restore("other")
        with patch.object(users, "key", side_effect=[sample(4)]), self.assertRaises(ValueError):
            users.restore("wg-test")
        self.assertFalse(self.live)

    def test_restore_with_restricted_service_permissions(self):
        self.add("phone")
        self.set_limit.assert_called_once_with(users.resource.RLIMIT_CORE, (0, 0))
        self.set_limit.reset_mock()
        self.set_limit.side_effect = PermissionError(13, "Permission denied")
        self.live.clear()
        self.folder.chmod(0o500)
        try:
            users.restore("wg-test")
        finally:
            self.folder.chmod(0o700)
        self.set_limit.assert_not_called()
        self.assertEqual(self.live, {sample(13): "10.90.0.2/32"})
        self.assertFalse((self.folder / ".lock").exists())

    def test_add_stops_before_key_generation_if_limit_denied(self):
        self.set_limit.side_effect = PermissionError(13, "Permission denied")
        with self.assertRaisesRegex(ValueError, "RLIMIT_CORE"):
            self.add("phone")
        self.assertEqual(self.seed, 10)
        self.assertFalse(self.live)
        self.assertFalse(users.load(users.settings()))
        users.deliver.assert_not_called()

    def test_formats(self):
        users.add("laptop", conf=True, nm=True)
        self.assertIsNone(self.qr)
        ip, image, files = users.deliver.call_args.args
        self.assertIsNone(image)
        self.assertEqual(str(ip), "10.90.0.2")
        self.assertEqual(self.live, {sample(13): "10.90.0.2/32"})
        conf = configparser.ConfigParser()
        conf.read_string(files["wg-test.conf"])
        nm = configparser.ConfigParser()
        nm.read_string(files["wg-test.nmconnection"])
        self.assertEqual(nm["wireguard"]["private-key"], conf["Interface"]["PrivateKey"])
        self.assertEqual(nm["ipv4"]["address1"], conf["Interface"]["Address"])
        self.assertEqual(nm["ipv4"]["dns"], conf["Interface"]["DNS"] + ";")
        for family in ("ip4", "ip6"):
            self.assertEqual(nm["wireguard"][f"{family}-auto-default-route"], "1")
        self.assertFalse(nm["connection"].getboolean("autoconnect"))
        self.assertEqual(nm["wireguard-peer." + sample(3)]["endpoint"], conf["Peer"]["Endpoint"])
        self.assertNotIn(sample(12), (self.folder / "laptop.peer").read_text())

    def test_exports(self):
        with patch.object(users, "RUNTIME", self.folder):
            with users.exports({"wg0.conf": "example"}) as paths:
                self.assertEqual(paths[0].stat().st_mode & 0o777, 0o600)
                self.assertEqual(paths[0].read_text(), "example")
                self.assertFalse(paths[0].parent.stat().st_mode & 0o022)
            self.assertFalse(paths[0].exists())
            with self.assertRaises(KeyboardInterrupt):
                with users.exports({"wg0.nmconnection": "example"}) as paths:
                    raise KeyboardInterrupt
            self.assertFalse(paths[0].parent.exists())

    def test_custom_port_and_dns(self):
        (self.folder / "settings.json").write_text(
            '{"interface":"wg-test","endpoint":"vpn.example.org","dns":"10.90.0.2","port":42424}')
        users.add("one", qr=True, conf=True, nm=True)
        addr, image, files = users.deliver.call_args.args
        self.assertEqual(str(addr), "10.90.0.3")
        self.assertTrue(image)
        self.assertEqual(self.qr, files["wg-test.conf"])
        self.assertIn("endpoint=vpn.example.org:42424", files["wg-test.nmconnection"])
        self.assertEqual(len(users.load(users.settings())), 1)

    def test_validate_endpoint(self):
        for host in ("unqualified", "example.org\nPostUp=x", "vpn.example.org:123", "300.1.2.3"):
            (self.folder / "settings.json").write_text(json.dumps({
                "interface": "wg-test", "endpoint": host, "dns": "10.90.0.1"}))
            with self.assertRaises(ValueError):
                self.add("phone")
        self.assertFalse(self.live)

    def test_require_terminal(self):
        with patch("sys.stdout.isatty", return_value=False), self.assertRaises(ValueError):
            self.add("phone")
        with patch("shutil.get_terminal_size", return_value=os.terminal_size((2, 1))), self.assertRaises(ValueError):
            self.add("phone")
        self.assertFalse(self.live)
        self.assertFalse(users.load(users.settings()))
        users.deliver.assert_not_called()

    def test_cancel(self):
        self.add("keep")
        for error in (KeyboardInterrupt, EOFError, OSError):
            users.deliver.side_effect = error
            with self.assertRaises(error):
                self.add("cancel")
            self.assertEqual(self.live, {sample(13): "10.90.0.2/32"})
            self.assertEqual(list(users.load(users.settings())), ["keep"])

    def test_timeout_after_activation(self):
        def timeout(server, ip, pub):
            self.live[pub] = f"{ip}/32"
            raise subprocess.TimeoutExpired([users.WG], 10)

        with patch.object(users, "activate", timeout), self.assertRaises(subprocess.TimeoutExpired):
            self.add("phone")
        self.assertFalse(self.live)
        self.assertFalse(users.load(users.settings()))
        users.deliver.assert_not_called()

    def test_rollback(self):
        self.fail = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.add("phone")
        self.assertFalse(users.load(users.settings()))
        users.deliver.assert_not_called()
        self.fail = False
        self.add("phone")
        self.fail = True
        with patch("builtins.input", return_value="phone"), self.assertRaises(subprocess.CalledProcessError):
            users.revoke("phone")
        self.assertIn("phone", users.load(users.settings()))


if __name__ == "__main__":
    with contextlib.redirect_stdout(io.StringIO()):
        unittest.main(verbosity=2)
