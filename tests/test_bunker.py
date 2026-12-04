# -*- coding: utf-8 -*-
"""Tests unitarios de Linux Wallet Bunker.

No necesitan Monero instalado: el motor RPC se prueba por integración aparte.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import bunker  # noqa: E402


REAL_ADDRESS = (
    "44SveabkuBE6699Uo11eN9Up8cLULcwyrZ3GnjaAGkkWF8TbJ3tCfiLddJyk6vdvJkGXxvK8sx"
    "81Q66YXjNtqUD6BrJvGPX"
)


class WalletNameTests(unittest.TestCase):
    def test_valid_names(self):
        for name in ("wallet_ahorro", "wallet-gastos", "A1", "a.b_c-d"):
            self.assertEqual(bunker.validate_wallet_name(name), name)

    def test_invalid_names(self):
        for name in ("", ".", "..", "-wallet", "wallet/../x", "wallet con espacios", "x" * 65, "foo.keys"):
            with self.assertRaises(bunker.BunkerError):
                bunker.validate_wallet_name(name)


class AmountTests(unittest.TestCase):
    def test_parse_xmr(self):
        cases = {
            "1": 10**12,
            "1.5": 1_500_000_000_000,
            "0.000000000001": 1,
            "1,5": 1_500_000_000_000,
            "1.0000000000000": 10**12,
            " 0.25 ": 250_000_000_000,
        }
        for text, expected in cases.items():
            self.assertEqual(bunker.parse_xmr_amount(text), expected, text)

    def test_parse_xmr_rejects(self):
        for text in ("", "0", "-1", "abc", "0.0000000000001", "1.0000000000001"):
            with self.assertRaises(bunker.BunkerError, msg=text):
                bunker.parse_xmr_amount(text)

    def test_format_xmr(self):
        self.assertEqual(bunker.format_xmr(0), "0")
        self.assertEqual(bunker.format_xmr(10**12), "1")
        self.assertEqual(bunker.format_xmr(1_500_000_000_000), "1.5")
        self.assertEqual(bunker.format_xmr(1), "0.000000000001")


class AddressTests(unittest.TestCase):
    def test_valid_address(self):
        self.assertEqual(bunker.normalize_address(REAL_ADDRESS), REAL_ADDRESS)
        self.assertEqual(
            bunker.normalize_address("monero:" + REAL_ADDRESS + "?tx_amount=1.5"),
            REAL_ADDRESS,
        )

    def test_invalid_address(self):
        for text in ("", "abc", REAL_ADDRESS[:-1], REAL_ADDRESS[:-1] + "0"):
            with self.assertRaises(bunker.BunkerError, msg=text):
                bunker.normalize_address(text)


class DaemonAddressTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(
            bunker.normalize_daemon_address("127.0.0.1", "mainnet"),
            "127.0.0.1:18081",
        )
        self.assertEqual(
            bunker.normalize_daemon_address("http://node.example:18081/", "mainnet"),
            "node.example:18081",
        )
        self.assertEqual(
            bunker.normalize_daemon_address("[::1]:38081", "stagenet"),
            "[::1]:38081",
        )
        self.assertEqual(
            bunker.normalize_daemon_address("::1", "testnet"),
            "[::1]:28081",
        )

    def test_rejects(self):
        for value in ("", "host:0", "host:99999", "host:abc", "a b:18081", "host/path"):
            with self.assertRaises(bunker.ConfigError, msg=value):
                bunker.normalize_daemon_address(value, "mainnet")


class DigestTests(unittest.TestCase):
    def test_parse_challenge(self):
        header = (
            'Digest qop="auth",algorithm=MD5,realm="monero-rpc",'
            'nonce="abc+/==",stale=false, '
            'Digest qop="auth",algorithm=MD5-sess,realm="monero-rpc",'
            'nonce="abc+/==",stale=false'
        )
        parsed = bunker.parse_digest_challenge(header)
        self.assertEqual(parsed["realm"], "monero-rpc")
        self.assertEqual(parsed["nonce"], "abc+/==")
        self.assertEqual(parsed["qop"], "auth")
        self.assertEqual(parsed["algorithm"], "MD5")

    def test_header_matches_known_digest(self):
        challenge = {
            "realm": "monero-rpc",
            "nonce": "ONtDfU0K1uZJnBTTshL2SA==",
            "qop": "auth",
            "algorithm": "MD5",
        }
        header = bunker.build_digest_header(
            "bunker",
            "testtoken123",
            "POST",
            "/json_rpc",
            challenge,
            cnonce="MGRiZThkY2ViMGZmMDgxYWU2NzAyOTk4ZmM0ZDVkNjE=",
            nc="00000001",
        )
        # Valor verificado contra curl --digest y monero-wallet-rpc 0.17.2.
        self.assertIn('response="aeb7f840848697ce1aef2e90a72e3390"', header)
        self.assertIn('username="bunker"', header)
        self.assertIn("qop=auth", header)


class WalletFilesTests(unittest.TestCase):
    def test_paths_and_listing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            good = root / "wallet_ahorro"
            good.mkdir()
            (good / "wallet_ahorro").write_text("cache")
            (good / "wallet_ahorro.keys").write_text("keys")
            bunker.write_meta(good, "wallet_ahorro", "mainnet")

            incomplete = root / "wallet_incompleta"
            incomplete.mkdir()
            (incomplete / "wallet_incompleta.keys").write_text("keys")

            (root / "not_a_wallet").mkdir()

            wallets = bunker.list_wallets(root)
            self.assertEqual([w.name for w in wallets], ["wallet_ahorro"])
            self.assertEqual(wallets[0].meta["network"], "mainnet")
            directory, wallet_file, keys_file = bunker.wallet_paths(
                root, "wallet_ahorro"
            )
            self.assertEqual(directory, good)
            self.assertEqual(wallet_file, good / "wallet_ahorro")
            self.assertEqual(keys_file, good / "wallet_ahorro.keys")

    def test_meta_roundtrip(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp) / "wallet_x"
            directory.mkdir()
            bunker.write_meta(directory, "wallet_x", "stagenet")
            meta = bunker.read_meta(directory)
            self.assertEqual(meta["name"], "wallet_x")
            self.assertEqual(meta["network"], "stagenet")
            self.assertTrue((directory / "meta.json").stat().st_mode & 0o077 == 0)


class SettingsTests(unittest.TestCase):
    def test_config_and_cli_override(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = root / "bunker.conf"
            config.write_text(
                "[bunker]\n"
                "network = stagenet\n"
                "daemon_address = 127.0.0.1:38081\n"
                "offline = true\n"
                "refresh_timeout = 30\n"
                "startup_timeout = 90\n",
                encoding="utf-8",
            )
            args = bunker.parse_args(
                ["--data-dir", str(root), "--config", str(config)]
            )
            settings = bunker.load_settings(args)
            self.assertEqual(settings.network, "stagenet")
            self.assertEqual(settings.daemon_address, "127.0.0.1:38081")
            self.assertTrue(settings.offline)
            self.assertEqual(settings.refresh_timeout, 30)
            self.assertEqual(settings.startup_timeout, 90)

    def test_cli_overrides_config(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = root / "bunker.conf"
            config.write_text("[bunker]\nnetwork = mainnet\n", encoding="utf-8")
            args = bunker.parse_args(
                [
                    "--data-dir",
                    str(root),
                    "--config",
                    str(config),
                    "--network",
                    "testnet",
                    "--daemon-address",
                    "node:28081",
                ]
            )
            settings = bunker.load_settings(args)
            self.assertEqual(settings.network, "testnet")
            self.assertEqual(settings.daemon_address, "node:28081")


class MiscTests(unittest.TestCase):
    def test_qr_command(self):
        command = bunker.build_qr_command("/usr/bin/qrencode", "monero:abc")
        self.assertEqual(command[0], "/usr/bin/qrencode")
        self.assertIn("UTF8", command)
        self.assertEqual(command[-1], "monero:abc")

    def test_free_port(self):
        port = bunker._pick_free_port()
        self.assertGreater(port, 0)
        self.assertLess(port, 65536)

    def test_shorten(self):
        self.assertEqual(bunker.shorten("abc"), "abc")
        self.assertEqual(bunker.shorten(REAL_ADDRESS), REAL_ADDRESS[:14] + "..." + REAL_ADDRESS[-10:])


if __name__ == "__main__":
    unittest.main()
