# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Elías Eduardo Liranza Pérez (eliaselp)
"""Tests unitarios de Linux Wallet Bunker.

No necesitan Monero instalado: el motor RPC se prueba por integración aparte.
"""

import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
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
            "1.0000000000000": 10**12,
            " 0.25 ": 250_000_000_000,
            "18446744.073709551615": 2**64 - 1,
        }
        for text, expected in cases.items():
            self.assertEqual(bunker.parse_xmr_amount(text), expected, text)

    def test_parse_xmr_rejects(self):
        for text in (
            "",
            "0",
            "-1",
            "abc",
            "0.0000000000001",
            "1.0000000000001",
            "1,5",
            "1,000",
            "1e999",
            "18446744.073709551616",
        ):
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
            bunker.parse_monero_uri("monero:" + REAL_ADDRESS + "?tx_amount=1.5"),
            (REAL_ADDRESS, 1_500_000_000_000, None),
        )
        self.assertEqual(
            bunker.parse_monero_uri("monero:" + REAL_ADDRESS),
            (REAL_ADDRESS, None, None),
        )

    def test_invalid_address(self):
        for text in ("", "abc", REAL_ADDRESS[:-1], REAL_ADDRESS[:-1] + "0"):
            with self.assertRaises(bunker.BunkerError, msg=text):
                bunker.normalize_address(text)

    def test_uri_with_payment_id(self):
        self.assertEqual(
            bunker.parse_monero_uri(
                "monero:" + REAL_ADDRESS + "?tx_payment_id=0011223344556677"
            ),
            (REAL_ADDRESS, None, "0011223344556677"),
        )
        for bad in ("xyz", "0011", "0" * 18):
            with self.assertRaises(bunker.BunkerError):
                bunker.parse_monero_uri(
                    "monero:" + REAL_ADDRESS + "?tx_payment_id=" + bad
                )
        with self.assertRaises(bunker.BunkerError):
            bunker.parse_monero_uri(
                "monero:" + REAL_ADDRESS + "?tx_description=hola"
            )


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
        for value in (
            "",
            "host:0",
            "host:99999",
            "host:abc",
            "a b:18081",
            "host/path",
            "https://node.example:18081",
            'host#comment:18081',
        ):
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
            self.assertFalse(meta["seed_confirmed"])
            self.assertTrue((directory / "meta.json").stat().st_mode & 0o077 == 0)
            bunker.update_meta(directory, seed_confirmed=True)
            self.assertTrue(bunker.read_meta(directory)["seed_confirmed"])
            self.assertTrue((directory / "meta.json").stat().st_mode & 0o077 == 0)


class DaemonConfigTests(unittest.TestCase):
    def test_daemon_config_lines(self):
        settings = bunker.Settings(
            data_dir=Path("/tmp"),
            daemon_address="node.example:18081",
            daemon_ssl="enabled",
            daemon_ssl_ca="/etc/ssl/certs/ca.pem",
            daemon_ssl_fingerprints="AA:BB",
            daemon_login="user:pass",
            proxy="socks5://127.0.0.1:9050",
            trusted_daemon=True,
        )
        lines = bunker.daemon_config_lines(settings)
        self.assertIn("daemon-address=node.example:18081", lines)
        self.assertIn("daemon-ssl=enabled", lines)
        self.assertIn("daemon-ssl-ca-certificates=/etc/ssl/certs/ca.pem", lines)
        self.assertIn("daemon-ssl-allowed-fingerprints=AA:BB", lines)
        self.assertIn("daemon-login=user:pass", lines)
        self.assertIn("proxy=socks5://127.0.0.1:9050", lines)
        self.assertIn("trusted-daemon=1", lines)

    def test_daemon_config_offline(self):
        settings = bunker.Settings(data_dir=Path("/tmp"), offline=True)
        self.assertEqual(bunker.daemon_config_lines(settings), ["offline=1"])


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
            config.chmod(0o600)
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
            config.chmod(0o600)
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


class MountTests(unittest.TestCase):
    def test_dm_crypt_detection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            lvm_dir = root / "dev" / "block" / "253:0" / "dm"
            lvm_dir.mkdir(parents=True)
            (lvm_dir / "uuid").write_text("LVM-abc123\n")
            self.assertFalse(bunker._has_dm_crypt("253:0", sys_root=root))

            crypt_dir = root / "dev" / "block" / "253:1" / "dm"
            crypt_dir.mkdir(parents=True)
            (crypt_dir / "uuid").write_text("CRYPT-LUKS2-abc123\n")
            self.assertTrue(bunker._has_dm_crypt("253:1", sys_root=root))

            # LVM encima de LUKS: el dm-crypt aparece como slave.
            upper = root / "dev" / "block" / "253:2"
            (upper / "dm").mkdir(parents=True)
            (upper / "dm" / "uuid").write_text("LVM-upper\n")
            (upper / "slaves").mkdir()
            (upper / "slaves" / "dm-1").mkdir()
            class_dir = root / "class" / "block" / "dm-1"
            class_dir.mkdir(parents=True)
            (class_dir / "dev").write_text("253:1\n")
            self.assertTrue(bunker._has_dm_crypt("253:2", sys_root=root))

    def test_mountinfo_has_current_path(self):
        entry = bunker.mount_info(Path.cwd())
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertTrue(entry.mount_point.is_absolute())
        encrypted, description = bunker.encryption_status(Path.cwd())
        self.assertIsInstance(encrypted, bool)
        self.assertIn("(", description)


class HistoryAndFeeTests(unittest.TestCase):
    def test_history_entries(self):
        result = {
            "in": [
                {
                    "amount": 10**12,
                    "fee": 0,
                    "height": 100,
                    "timestamp": 1700000000,
                    "txid": "a" * 64,
                }
            ],
            "out": [
                {
                    "amount": 2 * 10**12,
                    "fee": 10**9,
                    "height": 0,
                    "timestamp": 1700000100,
                    "txid": "b" * 64,
                    "destinations": [
                        {"address": REAL_ADDRESS, "amount": 2 * 10**12}
                    ],
                }
            ],
            "pool": [
                {
                    "amount": 3 * 10**12,
                    "height": 0,
                    "timestamp": 1700000200,
                    "txid": "c" * 64,
                }
            ],
        }
        entries = bunker.history_entries(result, chain_height=110)
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0]["type"], "POOL")
        self.assertEqual(entries[1]["type"], "OUT")
        self.assertEqual(entries[1]["destination"], REAL_ADDRESS)
        self.assertEqual(entries[2]["confirmations"], 11)

    def test_estimate_fee_atomic(self):
        self.assertEqual(bunker.estimate_fee_atomic(1000, 80, 10000), 80000)
        self.assertEqual(bunker.estimate_fee_atomic(1001, 80, 10000), 90000)
        self.assertIsNone(bunker.estimate_fee_atomic(0, 80))
        self.assertIsNone(bunker.estimate_fee_atomic(1000, 0))

    def test_daemon_fee_estimate(self):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 - API de http.server
                length = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(length)
                body = json.dumps(
                    {
                        "id": "0",
                        "jsonrpc": "2.0",
                        "result": {
                            "fee": 80,
                            "fees": [40, 80, 160, 320],
                            "quantization_mask": 10000,
                            "status": "OK",
                        },
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # silencia el log del test
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            settings = bunker.Settings(
                data_dir=Path("/tmp"),
                daemon_address=f"127.0.0.1:{server.server_address[1]}",
                offline=False,
            )
            result = bunker.daemon_fee_estimate(settings)
            assert result is not None
            self.assertEqual(result["fee"], 80)
            self.assertEqual(result["fees"][1], 80)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_idle_timeout_setting(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = root / "bunker.conf"
            config.write_text(
                "[bunker]\nidle_timeout = 15\nrpc_tls = false\n", encoding="utf-8"
            )
            config.chmod(0o600)
            args = bunker.parse_args(
                ["--data-dir", str(root), "--config", str(config)]
            )
            settings = bunker.load_settings(args)
            self.assertEqual(settings.idle_timeout, 15)
            self.assertFalse(settings.rpc_tls)


class TxFileTests(unittest.TestCase):
    def test_roundtrip_and_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            settings = bunker.Settings(data_dir=Path(temp))
            wallet = bunker.Wallet(
                name="w",
                directory=Path(temp) / "w",
                wallet_file=Path(temp) / "w" / "w",
                keys_file=Path(temp) / "w" / "w.keys",
            )
            payload = {
                "kind": bunker.UNSIGNED_TX_KIND,
                "unsigned_txset": "abcd",
                "amount": 1,
            }
            path = bunker.write_tx_payload(settings, "unsigned", wallet, payload)
            self.assertTrue(path.exists())
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            self.assertEqual(bunker.read_tx_payload(path), payload)
            self.assertEqual(
                bunker.resolve_tx_path(settings, path.name), path.resolve()
            )

    def test_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            settings = bunker.Settings(data_dir=Path(temp))
            target = Path(temp) / "target.json"
            target.write_text("{}")
            link = Path(temp) / "outbox" / "link.json"
            link.parent.mkdir()
            link.symlink_to(target)
            with self.assertRaises(bunker.BunkerError):
                bunker.resolve_tx_path(settings, str(link))

    def test_summarize_unsigned_description(self):
        result = {
            "desc": [
                {
                    "fee": 1000,
                    "change_amount": 500,
                    "payment_id": "0011223344556677",
                    "recipients": [
                        {"address": REAL_ADDRESS, "amount": 2000}
                    ],
                }
            ]
        }
        summary = bunker.summarize_unsigned_description(result)
        self.assertEqual(summary["fee"], 1000)
        self.assertEqual(summary["change"], 500)
        self.assertEqual(summary["recipients"][0]["amount"], 2000)
        self.assertEqual(summary["payment_ids"], ["0011223344556677"])


class RPCParamsTests(unittest.TestCase):
    def _client(self):
        settings = bunker.Settings(data_dir=Path("/tmp"))
        return bunker.MoneroRPC(settings, Path("/tmp"), "wallet")

    def test_transfer_includes_payment_id(self):
        client = self._client()
        captured = {}

        def fake_rpc(method, params=None, timeout=None, retry=False):
            captured["method"] = method
            captured["params"] = params
            return {}

        client.rpc = fake_rpc  # type: ignore[assignment]
        client.transfer(REAL_ADDRESS, 123, 2, payment_id="0011223344556677")
        self.assertEqual(captured["method"], "transfer")
        self.assertEqual(captured["params"]["payment_id"], "0011223344556677")
        self.assertEqual(captured["params"]["destinations"][0]["amount"], 123)

    def test_watch_only_rpc_params(self):
        client = self._client()
        calls = []

        def fake_rpc(method, params=None, timeout=None, retry=False):
            calls.append((method, params))
            return {"address": REAL_ADDRESS, "signed_txset": "s", "tx_hash_list": ["h"]}

        client.rpc = fake_rpc  # type: ignore[assignment]
        client.generate_from_keys(
            "w", "password123456", REAL_ADDRESS, "ab" * 32, 10, "English"
        )
        client.describe_unsigned("unsigned")
        client.sign_transfer("unsigned")
        client.submit_transfer("signed")
        client.transfer(
            REAL_ADDRESS,
            123,
            2,
            do_not_relay=True,
            get_tx_hex=True,
            get_tx_metadata=True,
        )
        self.assertEqual(calls[0][0], "generate_from_keys")
        self.assertNotIn("spendkey", calls[0][1])
        self.assertEqual(calls[1][0], "describe_transfer")
        self.assertEqual(calls[2][0], "sign_transfer")
        self.assertEqual(calls[3][0], "submit_transfer")
        self.assertTrue(calls[4][1]["do_not_relay"])
        self.assertTrue(calls[4][1]["get_tx_hex"])
        self.assertTrue(calls[4][1]["get_tx_metadata"])

    def test_restore_and_transfers_params(self):
        client = self._client()
        calls = []

        def fake_rpc(method, params=None, timeout=None, retry=False):
            calls.append((method, params))
            return {"address": REAL_ADDRESS} if method.startswith("restore") else {}

        client.rpc = fake_rpc  # type: ignore[assignment]
        client.restore_wallet("w", "password123456", "seed words", 123, "English")
        client.get_transfers()
        self.assertEqual(calls[0][0], "restore_deterministic_wallet")
        self.assertEqual(calls[0][1]["restore_height"], 123)
        self.assertEqual(calls[1][0], "get_transfers")
        self.assertTrue(calls[1][1]["pool"])


class InstallerTests(unittest.TestCase):
    def test_paths(self):
        user = bunker._deps_paths("user")
        self.assertTrue(str(user.prefix).startswith(str(Path.home())))
        self.assertEqual(user.bin_dir, Path.home() / ".local" / "bin")
        system = bunker._deps_paths("system")
        self.assertEqual(system.prefix, Path("/opt/linux-wallet-bunker-monero"))
        self.assertEqual(system.bin_dir, Path("/usr/local/bin"))

    def test_wrapper_resolves_symlink(self):
        wrapper = bunker._apt_wrapper("monero-wallet-rpc")
        self.assertIn("readlink -f", wrapper)
        self.assertIn("LD_LIBRARY_PATH", wrapper)

    def test_install_flags_parse(self):
        args = bunker.parse_args(
            ["--install-deps", "--from-apt", "--no-path", "--user"]
        )
        self.assertTrue(args.install_deps)
        self.assertTrue(args.from_apt)
        self.assertTrue(args.no_path)
        self.assertTrue(args.user)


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
