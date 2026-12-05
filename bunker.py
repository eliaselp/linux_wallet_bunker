#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Elías Eduardo Liranza Pérez (eliaselp)
"""Linux Wallet Bunker.

Gestor de wallets de Monero por consola, pensado para vivir dentro de un
volumen cifrado (LUKS, VeraCrypt, gocryptfs, etc.).

El script es solo la interfaz. El motor es ``monero-wallet-rpc``, el binario
oficial del paquete Monero CLI. Cada sesión abre el RPC en 127.0.0.1, con un
puerto y unas credenciales aleatorias, y lo cierra al salir.

Principios de diseño:

* La contraseña de la wallet nunca se pasa por argv ni se escribe en disco.
  Se envía al RPC local mediante ``open_wallet`` / ``create_wallet``.
* El RPC escucha solo en loopback y exige autenticación HTTP Digest.
* El archivo de configuración del RPC vive en /dev/shm y se borra en cuanto
  el proceso termina de arrancar.
* La semilla se muestra una sola vez al crear la wallet y se pide confirmar
  tres palabras al azar. No se guarda en disco.
* Todo el estado sensible (wallet, cache, metadatos) vive bajo ``data/``,
  que debe estar en un volumen cifrado.
"""

from __future__ import annotations

import argparse
import base64
import configparser
import contextlib
import dataclasses
import datetime as _dt
import decimal
import getpass
import hashlib
import http.client
import json
import os
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import ssl
import tarfile
import stat
import subprocess
import sys
import tempfile
import termios
import threading
import time
import tty
from collections import deque
from pathlib import Path
from typing import Any, Iterator, Optional
from urllib.parse import parse_qs

try:  # Linux / macOS
    import fcntl
except ImportError:  # pragma: no cover - el proyecto es Linux-first
    fcntl = None  # type: ignore[assignment]

try:  # Linux
    import ctypes

    _LIBC = ctypes.CDLL("libc.so.6", use_errno=True)
except (ImportError, OSError):
    ctypes = None  # type: ignore[assignment]
    _LIBC = None

try:  # Linux / macOS
    import resource
except ImportError:  # pragma: no cover
    resource = None  # type: ignore[assignment]


APP_NAME = "linux_wallet_bunker"
VERSION = "0.7.0"
DEFAULT_DATA_DIR = Path(__file__).resolve().parent / "data"
MIN_PASSWORD_LENGTH = 12
ATOMIC_UNITS = decimal.Decimal(10) ** 12
MAX_PICONERO = (2**64) - 1  # uint64 de Monero
NETWORKS = ("mainnet", "stagenet", "testnet")
UNSIGNED_TX_KIND = "linux-wallet-bunker-unsigned"
SIGNED_TX_KIND = "linux-wallet-bunker-signed"
MONERO_DOWNLOAD_URL = "https://downloads.getmonero.org/cli/linux64"
MONERO_APT_PACKAGES = (
    "monero",
    "libboost-chrono1.74.0",
    "libboost-program-options1.74.0",
    "libboost-filesystem1.74.0",
    "libhidapi-libusb0",
    "librandomx0",
    "libunbound8",
    "libnorm1",
    "libpgm-5.3-0",
    "libsodium23",
    "libzmq5",
    "libunwind8",
)
MONERO_BIN_NAMES = ("monero-wallet-rpc", "monero-wallet-cli", "monerod")
PATH_MARKER_START = "# >>> linux-wallet-bunker PATH >>>"
PATH_MARKER_END = "# <<< linux-wallet-bunker PATH <<<"
DEFAULT_DAEMON_PORTS = {"mainnet": 18081, "stagenet": 38081, "testnet": 28081}
WALLET_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
BASE58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]+$")
DIGEST_PARAM_RE = re.compile(
    r'([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))'
)


# ---------------------------------------------------------------------------
# Errores
# ---------------------------------------------------------------------------


class BunkerError(Exception):
    """Error controlado que se muestra al usuario."""


class ConfigError(BunkerError):
    """Configuración inválida."""


class DependencyError(BunkerError):
    """Falta un binario o no es ejecutable."""


class AuthError(BunkerError):
    """No se pudo autenticar la wallet."""


class TLSPinError(BunkerError):
    """El certificado TLS del RPC local no coincide con el esperado."""


class RPCError(BunkerError):
    """Error devuelto por monero-wallet-rpc."""

    def __init__(self, code: Any, message: str):
        self.code = code
        self.message = message or "Error RPC sin detalle"
        super().__init__(f"{self.message} (RPC {code})")


class UserCancelled(BunkerError):
    """El usuario canceló la operación."""


# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Settings:
    data_dir: Path
    config_path: Optional[Path] = None
    network: str = "mainnet"
    daemon_address: Optional[str] = None
    trusted_daemon: bool = False
    offline: bool = False
    no_refresh: bool = False
    allow_unencrypted: bool = False
    allow_weak_password: bool = False
    init_data_dir: bool = False
    refresh_timeout: int = 120
    startup_timeout: int = 120
    idle_timeout: int = 300
    rpc_tls: bool = True
    daemon_ssl: str = "autodetect"
    daemon_ssl_ca: Optional[str] = None
    daemon_ssl_fingerprints: Optional[str] = None
    daemon_login: Optional[str] = None
    proxy: Optional[str] = None
    rpc_binary: str = "monero-wallet-rpc"
    qrencode_binary: str = "qrencode"
    openssl_binary: str = "openssl"
    qrencode_path: Optional[str] = None
    openssl_path: Optional[str] = None
    monero_version: str = ""


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    epilog = """\
Ejemplos:
  ./bunker.py --data-dir /media/bunker/data
  ./bunker.py --data-dir /media/bunker/data --network stagenet
  ./bunker.py --data-dir /media/bunker/data --offline --no-refresh

La primera vez, copia bunker.conf.example a <data-dir>/bunker.conf.
"""
    parser = argparse.ArgumentParser(
        prog="bunker.py",
        description="Gestor TUI de wallets de Monero sobre un volumen cifrado.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=epilog,
    )
    parser.add_argument(
        "--data-dir",
        metavar="DIR",
        help="Directorio de datos (por defecto: ./data junto al script).",
    )
    parser.add_argument(
        "--config",
        metavar="FILE",
        help="Archivo de configuración (por defecto: <data-dir>/bunker.conf).",
    )
    parser.add_argument(
        "--network",
        choices=NETWORKS,
        help="Red de Monero: mainnet (defecto), stagenet o testnet.",
    )
    parser.add_argument(
        "--daemon-address",
        metavar="HOST:PORT",
        help="Nodo monerod, por ejemplo 127.0.0.1:18081.",
    )
    parser.add_argument(
        "--daemon-ssl",
        choices=("autodetect", "enabled", "disabled"),
        help="TLS hacia monerod (defecto: autodetect).",
    )
    parser.add_argument(
        "--daemon-ca",
        metavar="FILE",
        help="CA/certificado PEM para verificar el monerod TLS.",
    )
    parser.add_argument(
        "--daemon-fingerprint",
        metavar="SHA1",
        help="Fingerprint(s) SHA-1 permitidos para el monerod TLS (separados por comas).",
    )
    parser.add_argument(
        "--proxy",
        metavar="URL",
        help="Proxy SOCKS para el nodo, por ejemplo socks5://127.0.0.1:9050 (Tor).",
    )
    parser.add_argument(
        "--trusted-daemon",
        action="store_true",
        help="Marca el nodo como propio/confiable (no uses esto con nodos remotos).",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="No conectar a ningún nodo. Solo permite direcciones, saldo en caché y semilla.",
    )
    parser.add_argument(
        "--no-refresh",
        action="store_true",
        help="No sincronizar automáticamente al abrir una wallet.",
    )
    parser.add_argument(
        "--refresh-timeout",
        type=int,
        metavar="SEG",
        help="Segundos máximos para sincronizar (defecto: 120).",
    )
    parser.add_argument(
        "--startup-timeout",
        type=int,
        metavar="SEG",
        help="Segundos máximos para arrancar/descifrar (defecto: 120).",
    )
    parser.add_argument(
        "--idle-timeout",
        type=int,
        metavar="SEG",
        help="Bloquear la wallet tras N segundos sin actividad; 0 desactiva (defecto: 300).",
    )
    parser.add_argument(
        "--no-rpc-tls",
        action="store_true",
        help="Desactiva TLS en el RPC local (solo depuración; no recomendado).",
    )
    parser.add_argument(
        "--allow-unencrypted",
        action="store_true",
        help="Permitir un data-dir que no parece estar en un volumen cifrado. Solo para pruebas.",
    )
    parser.add_argument(
        "--init-data-dir",
        action="store_true",
        help="Crear el data-dir si no existe (el padre debe existir).",
    )
    parser.add_argument(
        "--allow-weak-password",
        action="store_true",
        help="Permitir contraseñas nuevas de menos de %d caracteres." % MIN_PASSWORD_LENGTH,
    )
    parser.add_argument(
        "--rpc-binary",
        metavar="PATH",
        help="Ruta o nombre de monero-wallet-rpc (defecto: monero-wallet-rpc).",
    )
    parser.add_argument(
        "--qrencode",
        metavar="PATH",
        help="Ruta o nombre de qrencode (defecto: qrencode).",
    )
    parser.add_argument(
        "--install-deps",
        action="store_true",
        help="Instala de forma idempotente Python/qrencode/openssl/Monero CLI.",
    )
    parser.add_argument(
        "--check-deps",
        action="store_true",
        help="Verifica las dependencias sin instalar nada.",
    )
    parser.add_argument(
        "--uninstall-deps",
        action="store_true",
        help="Desinstala el Monero CLI local instalado por --install-deps.",
    )
    parser.add_argument(
        "--from-apt",
        action="store_true",
        help="Con --install-deps: usa el paquete monero de Debian/Ubuntu (sin root).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Con --install-deps: reinstala aunque ya exista.",
    )
    parser.add_argument(
        "--no-path",
        action="store_true",
        help="Con --install-deps: no modifica ~/.profile.",
    )
    parser.add_argument(
        "--archive",
        metavar="FILE",
        help="Con --install-deps: usa un tarball de Monero CLI ya descargado.",
    )
    parser.add_argument(
        "--purge-cache",
        action="store_true",
        help="Con --uninstall-deps: borra también la caché de descargas.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Muestra lo que haría --install-deps/--uninstall-deps.",
    )
    parser.add_argument(
        "--user",
        action="store_true",
        help="Con --install-deps: fuerza instalación en el usuario actual.",
    )
    parser.add_argument(
        "--system",
        action="store_true",
        help="Con --install-deps: instala en /opt y /usr/local (requiere root).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )
    return parser.parse_args(argv)


def _parse_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y", "si", "sí", "on"):
        return True
    if text in ("0", "false", "no", "n", "off", ""):
        return False
    raise ConfigError(f"Valor booleano inválido: {value!r}")


def _parse_int(value: Any, default: int, minimum: int, maximum: int, name: str) -> int:
    if value is None or value == "":
        return default
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{name} debe ser un número entero") from exc
    if not minimum <= number <= maximum:
        raise ConfigError(f"{name} debe estar entre {minimum} y {maximum}")
    return number


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return _parse_bool(value, default)


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    return _parse_int(value, default, minimum, maximum, name)


def daemon_config_lines(settings: Settings) -> list[str]:
    if settings.offline:
        return ["offline=1"]
    if not settings.daemon_address:
        raise ConfigError("Falta daemon_address")
    lines = [f"daemon-address={settings.daemon_address}"]
    if settings.daemon_ssl != "autodetect":
        lines.append(f"daemon-ssl={settings.daemon_ssl}")
    if settings.daemon_ssl_ca:
        lines.append(f"daemon-ssl-ca-certificates={settings.daemon_ssl_ca}")
    if settings.daemon_ssl_fingerprints:
        lines.append(
            f"daemon-ssl-allowed-fingerprints={settings.daemon_ssl_fingerprints}"
        )
    if settings.daemon_login:
        lines.append(f"daemon-login={settings.daemon_login}")
    if settings.proxy:
        lines.append(f"proxy={settings.proxy}")
    if settings.trusted_daemon:
        lines.append("trusted-daemon=1")
    return lines


def normalize_daemon_address(value: str, network: str) -> str:
    """Normaliza host[:puerto] y quita esquemas http(s) accidentales."""
    text = str(value).strip()
    if not text:
        raise ConfigError("daemon_address está vacío")
    if "\n" in text or "\r" in text or "\x00" in text:
        raise ConfigError("daemon_address contiene caracteres inválidos")
    if any(char in text for char in '#"\'\\'):
        raise ConfigError("daemon_address contiene caracteres no permitidos")
    if "://" in text:
        scheme, text = text.split("://", 1)
        if scheme.lower() == "https":
            raise ConfigError(
                "https:// no está soportado por daemon_address (Monero usa HTTP "
                "plano o su propia opción de TLS). Usa host:puerto y protege la "
                "red con un nodo local o Tor."
            )
        if scheme.lower() not in ("", "http"):
            raise ConfigError(f"Esquema no soportado en daemon_address: {scheme}")
    text = text.rstrip("/")
    if not text:
        raise ConfigError("daemon_address está vacío")
    default_port = DEFAULT_DAEMON_PORTS.get(network, 18081)
    if text.startswith("["):  # IPv6 entre corchetes
        if "]:" in text:
            host, port = text.rsplit("]:", 1)
            host = host + "]"
        else:
            host, port = text, str(default_port)
    elif text.count(":") == 1:
        host, port = text.rsplit(":", 1)
    elif ":" in text:  # IPv6 sin corchetes: se asume puerto por defecto
        host, port = f"[{text}]", str(default_port)
    else:
        host, port = text, str(default_port)
    if not host:
        raise ConfigError("daemon_address no tiene host")
    if any(ch.isspace() for ch in host):
        raise ConfigError("daemon_address contiene espacios")
    if "/" in host:
        raise ConfigError("daemon_address no debe incluir una ruta")
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ConfigError(f"Puerto inválido en daemon_address: {port!r}")
    return f"{host}:{int(port)}"


def load_settings(args: argparse.Namespace) -> Settings:
    raw_data_dir = (
        args.data_dir
        or os.environ.get("BUNKER_DATA_DIR")
        or str(DEFAULT_DATA_DIR)
    )
    data_dir = Path(raw_data_dir).expanduser()
    if not data_dir.is_absolute():
        data_dir = (Path.cwd() / data_dir).resolve()
    else:
        data_dir = data_dir.resolve()

    raw_config = (
        args.config
        or os.environ.get("BUNKER_CONFIG")
        or str(data_dir / "bunker.conf")
    )
    config_path = Path(raw_config).expanduser()
    if not config_path.is_absolute():
        config_path = (Path.cwd() / config_path).resolve()
    else:
        config_path = config_path.resolve()

    explicit_config = bool(args.config or os.environ.get("BUNKER_CONFIG"))
    if explicit_config and not config_path.exists():
        raise ConfigError(f"No existe el archivo de configuración: {config_path}")
    check_config_file_security(config_path)

    settings = Settings(data_dir=data_dir, config_path=config_path)
    if config_path.exists():
        parser = configparser.ConfigParser(interpolation=None)
        try:
            with config_path.open("r", encoding="utf-8") as handle:
                parser.read_file(handle)
        except (OSError, configparser.Error) as exc:
            raise ConfigError(f"No se pudo leer {config_path}: {exc}") from exc
        if parser.sections() and not parser.has_section("bunker"):
            raise ConfigError(f"{config_path} no tiene una sección [bunker]")
        if parser.has_section("bunker"):
            section = parser["bunker"]
            if section.get("network"):
                settings.network = section.get("network", "").strip().lower()
            if section.get("daemon_address"):
                settings.daemon_address = section.get("daemon_address", "").strip()
            if section.get("trusted_daemon") is not None:
                settings.trusted_daemon = _parse_bool(section.get("trusted_daemon"))
            if section.get("offline") is not None:
                settings.offline = _parse_bool(section.get("offline"))
            if section.get("no_refresh") is not None:
                settings.no_refresh = _parse_bool(section.get("no_refresh"))
            if section.get("allow_unencrypted") is not None:
                settings.allow_unencrypted = _parse_bool(section.get("allow_unencrypted"))
            if section.get("allow_weak_password") is not None:
                settings.allow_weak_password = _parse_bool(
                    section.get("allow_weak_password")
                )
            settings.refresh_timeout = _parse_int(
                section.get("refresh_timeout"),
                settings.refresh_timeout,
                10,
                3600,
                "refresh_timeout",
            )
            settings.startup_timeout = _parse_int(
                section.get("startup_timeout"),
                settings.startup_timeout,
                20,
                600,
                "startup_timeout",
            )
            settings.idle_timeout = _parse_int(
                section.get("idle_timeout"),
                settings.idle_timeout,
                0,
                86400,
                "idle_timeout",
            )
            if section.get("rpc_tls") is not None:
                settings.rpc_tls = _parse_bool(section.get("rpc_tls"))
            if section.get("daemon_ssl"):
                settings.daemon_ssl = section.get("daemon_ssl", "").strip().lower()
            if section.get("daemon_ssl_ca"):
                settings.daemon_ssl_ca = section.get("daemon_ssl_ca", "").strip()
            if section.get("daemon_ssl_fingerprints"):
                settings.daemon_ssl_fingerprints = section.get(
                    "daemon_ssl_fingerprints", ""
                ).strip()
            if section.get("daemon_login"):
                settings.daemon_login = section.get("daemon_login", "").strip()
            if section.get("proxy"):
                settings.proxy = section.get("proxy", "").strip()
            settings.rpc_binary = (
                section.get("monero_wallet_rpc", settings.rpc_binary).strip()
                or settings.rpc_binary
            )
            settings.qrencode_binary = (
                section.get("qrencode", settings.qrencode_binary).strip()
                or settings.qrencode_binary
            )
            settings.openssl_binary = (
                section.get("openssl", settings.openssl_binary).strip()
                or settings.openssl_binary
            )

    env_network = os.environ.get("BUNKER_NETWORK")
    if env_network:
        settings.network = env_network.strip().lower()
    env_daemon = os.environ.get("BUNKER_DAEMON_ADDRESS")
    if env_daemon:
        settings.daemon_address = env_daemon.strip()
    settings.offline = _env_bool("BUNKER_OFFLINE", settings.offline)
    settings.trusted_daemon = _env_bool("BUNKER_TRUSTED_DAEMON", settings.trusted_daemon)
    settings.no_refresh = _env_bool("BUNKER_NO_REFRESH", settings.no_refresh)
    settings.allow_unencrypted = _env_bool(
        "BUNKER_ALLOW_UNENCRYPTED", settings.allow_unencrypted
    )
    settings.allow_weak_password = _env_bool(
        "BUNKER_ALLOW_WEAK_PASSWORD", settings.allow_weak_password
    )
    settings.refresh_timeout = _env_int(
        "BUNKER_REFRESH_TIMEOUT", settings.refresh_timeout, 10, 3600
    )
    settings.startup_timeout = _env_int(
        "BUNKER_STARTUP_TIMEOUT", settings.startup_timeout, 20, 600
    )
    settings.idle_timeout = _env_int("BUNKER_IDLE_TIMEOUT", settings.idle_timeout, 0, 86400)
    settings.rpc_tls = _env_bool("BUNKER_RPC_TLS", settings.rpc_tls)
    if os.environ.get("BUNKER_DAEMON_SSL"):
        settings.daemon_ssl = os.environ["BUNKER_DAEMON_SSL"].strip().lower()
    if os.environ.get("BUNKER_DAEMON_CA"):
        settings.daemon_ssl_ca = os.environ["BUNKER_DAEMON_CA"].strip()
    if os.environ.get("BUNKER_DAEMON_FINGERPRINTS"):
        settings.daemon_ssl_fingerprints = os.environ[
            "BUNKER_DAEMON_FINGERPRINTS"
        ].strip()
    if os.environ.get("BUNKER_DAEMON_LOGIN"):
        settings.daemon_login = os.environ["BUNKER_DAEMON_LOGIN"].strip()
    if os.environ.get("BUNKER_PROXY"):
        settings.proxy = os.environ["BUNKER_PROXY"].strip()
    settings.init_data_dir = _env_bool("BUNKER_INIT_DATA_DIR", settings.init_data_dir)
    if os.environ.get("BUNKER_RPC_BINARY"):
        settings.rpc_binary = os.environ["BUNKER_RPC_BINARY"]
    if os.environ.get("BUNKER_QRENCODE"):
        settings.qrencode_binary = os.environ["BUNKER_QRENCODE"]
    if os.environ.get("BUNKER_OPENSSL"):
        settings.openssl_binary = os.environ["BUNKER_OPENSSL"]

    if args.network:
        settings.network = args.network
    if args.daemon_address:
        settings.daemon_address = args.daemon_address
    if args.daemon_ssl:
        settings.daemon_ssl = args.daemon_ssl
    if args.daemon_ca:
        settings.daemon_ssl_ca = args.daemon_ca
    if args.daemon_fingerprint:
        settings.daemon_ssl_fingerprints = args.daemon_fingerprint
    if args.proxy:
        settings.proxy = args.proxy
    if args.trusted_daemon:
        settings.trusted_daemon = True
    if args.offline:
        settings.offline = True
    if args.no_refresh:
        settings.no_refresh = True
    if args.allow_unencrypted:
        settings.allow_unencrypted = True
    if args.allow_weak_password:
        settings.allow_weak_password = True
    if args.init_data_dir:
        settings.init_data_dir = True
    if args.refresh_timeout is not None:
        settings.refresh_timeout = _parse_int(
            args.refresh_timeout, settings.refresh_timeout, 10, 3600, "refresh_timeout"
        )
    if args.startup_timeout is not None:
        settings.startup_timeout = _parse_int(
            args.startup_timeout, settings.startup_timeout, 20, 600, "startup_timeout"
        )
    if args.idle_timeout is not None:
        settings.idle_timeout = _parse_int(
            args.idle_timeout, settings.idle_timeout, 0, 86400, "idle_timeout"
        )
    if args.no_rpc_tls:
        settings.rpc_tls = False
    if args.rpc_binary:
        settings.rpc_binary = args.rpc_binary
    if args.qrencode:
        settings.qrencode_binary = args.qrencode

    if settings.network not in NETWORKS:
        raise ConfigError(
            f"Red inválida: {settings.network!r}. Usa una de: {', '.join(NETWORKS)}"
        )
    if settings.daemon_ssl not in ("autodetect", "enabled", "disabled"):
        raise ConfigError(
            "daemon_ssl debe ser autodetect, enabled o disabled"
        )
    for name, value in (
        ("daemon_ssl_ca", settings.daemon_ssl_ca),
        ("daemon_ssl_fingerprints", settings.daemon_ssl_fingerprints),
        ("daemon_login", settings.daemon_login),
        ("proxy", settings.proxy),
    ):
        if value and any(char in value for char in "\n\r\x00"):
            raise ConfigError(f"{name} contiene caracteres inválidos")
    if settings.daemon_login and ":" not in settings.daemon_login:
        raise ConfigError("daemon_login debe tener formato usuario:password")
    if settings.daemon_ssl_ca:
        ca_path = Path(settings.daemon_ssl_ca).expanduser()
        if not ca_path.is_file():
            raise ConfigError(f"No existe daemon_ssl_ca: {ca_path}")
        settings.daemon_ssl_ca = str(ca_path.resolve())
    if not settings.daemon_address:
        settings.daemon_address = f"127.0.0.1:{DEFAULT_DAEMON_PORTS[settings.network]}"
    settings.daemon_address = normalize_daemon_address(
        settings.daemon_address, settings.network
    )
    return settings


# ---------------------------------------------------------------------------
# UI
# ---------------------------------------------------------------------------


def clear_screen() -> None:
    """Limpia con el comando clear; si no existe, usa ANSI."""
    if not sys.stdout.isatty():
        return
    clear_cmd = shutil.which("clear")
    if clear_cmd:
        try:
            result = subprocess.run(
                [clear_cmd],
                stdout=sys.stdout,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if result.returncode == 0:
                sys.stdout.flush()
                return
        except (OSError, subprocess.SubprocessError):
            pass
    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()


class UI:
    def __init__(self, color: Optional[bool] = None):
        if color is None:
            color = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
        self.color = bool(color)

    def _paint(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def bold(self, text: str) -> str:
        return self._paint("1", text)

    def green(self, text: str) -> str:
        return self._paint("32", text)

    def yellow(self, text: str) -> str:
        return self._paint("33", text)

    def red(self, text: str) -> str:
        return self._paint("31", text)

    def cyan(self, text: str) -> str:
        return self._paint("36", text)

    def clear(self) -> None:
        clear_screen()

    def banner(self) -> None:
        print(self.cyan("=" * 64))
        print(self.bold(f"  LINUX WALLET BUNKER  ·  Monero  ·  v{VERSION}"))
        print(self.cyan("=" * 64))

    def title(self, text: str) -> None:
        print()
        print(self.bold(text))
        print("-" * 64)

    def info(self, text: str) -> None:
        print(f"  {text}")

    def ok(self, text: str) -> None:
        print(f"  {self.green('[OK]')} {text}")

    def warn(self, text: str) -> None:
        print(f"  {self.yellow('[!]')} {text}")

    def error(self, text: str) -> None:
        print(f"  {self.red('[x]')} {text}", file=sys.stderr)

    def _read_line(self, prompt: str, hidden: bool = False) -> str:
        """Línea editable con cancelación por Esc en terminal TTY."""
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            if hidden:
                try:
                    return getpass.getpass(prompt)
                except EOFError as exc:
                    raise UserCancelled("Entrada terminada (EOF)") from exc
            try:
                return input(prompt)
            except EOFError as exc:
                raise UserCancelled("Entrada terminada (EOF)") from exc

        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        buffer: list[str] = []
        try:
            tty.setcbreak(fd)
            sys.stdout.write(prompt)
            sys.stdout.flush()
            while True:
                raw = os.read(fd, 1)
                if not raw:
                    raise UserCancelled("Entrada terminada (EOF)")
                if raw in (b"\r", b"\n"):
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    return "".join(buffer)
                if raw == b"\x1b":
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    raise UserCancelled("Cancelado con Esc")
                if raw in (b"\x7f", b"\x08"):
                    if buffer:
                        buffer.pop()
                        sys.stdout.write("\b \b")
                        sys.stdout.flush()
                    continue
                if raw == b"\x15":  # Ctrl+U
                    shown = len(buffer)
                    sys.stdout.write("\r" + " " * (len(prompt) + shown) + "\r")
                    sys.stdout.write(prompt)
                    sys.stdout.flush()
                    buffer.clear()
                    continue
                if raw == b"\x03":  # Ctrl+C si ISIG está desactivado
                    raise KeyboardInterrupt
                if raw[0] < 0x20:
                    continue
                if raw[0] >= 0x80:
                    if raw[0] & 0xE0 == 0xC0:
                        needed = 2
                    elif raw[0] & 0xF0 == 0xE0:
                        needed = 3
                    elif raw[0] & 0xF8 == 0xF0:
                        needed = 4
                    else:
                        continue
                    while len(raw) < needed:
                        extra = os.read(fd, 1)
                        if not extra:
                            break
                        raw += extra
                try:
                    char = raw.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                buffer.append(char)
                sys.stdout.write("*" if hidden else char)
                sys.stdout.flush()
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)

    def ask(self, prompt: str, strip: bool = True) -> str:
        value = self._read_line(prompt, hidden=False)
        return value.strip() if strip else value

    def ask_timeout(self, prompt: str, timeout: Optional[int]) -> Optional[str]:
        """Lee una línea con timeout; None significa que expiró la sesión."""
        if timeout is None or timeout <= 0:
            return self.ask(prompt)
        sys.stdout.write(prompt)
        sys.stdout.flush()
        try:
            ready, _, _ = select.select([sys.stdin], [], [], timeout)
        except (OSError, ValueError):
            return self.ask("")
        if not ready:
            print()
            return None
        try:
            line = sys.stdin.readline()
        except (OSError, ValueError) as exc:
            raise UserCancelled("Entrada terminada") from exc
        if line == "":
            raise UserCancelled("Entrada terminada (EOF)")
        return line.strip()

    def secret(self, prompt: str) -> str:
        return self._read_line(prompt, hidden=True)

    def pause(self, message: str = "Pulsa Enter para continuar...") -> None:
        self._read_line(message, hidden=False)


@contextlib.contextmanager
def spinner(message: str, enabled: Optional[bool] = None) -> Iterator[None]:
    if enabled is None:
        enabled = sys.stdout.isatty()
    if not enabled:
        print(f"  {message}")
        try:
            yield
        finally:
            pass
        return
    stop = threading.Event()

    def run() -> None:
        frames = "|/-\\"
        index = 0
        while not stop.wait(0.12):
            sys.stdout.write(f"\r  {message} {frames[index % len(frames)]}")
            sys.stdout.flush()
            index += 1
        sys.stdout.write("\r" + " " * (len(message) + 6) + "\r")
        sys.stdout.flush()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=1)


# ---------------------------------------------------------------------------
# Utilidades de wallet
# ---------------------------------------------------------------------------


MENU_TIMEOUT = object()


@dataclasses.dataclass
class MenuItem:
    label: str
    value: Any
    hint: str = ""
    shortcut: str = ""
    enabled: bool = True


def _read_menu_key(fd: int, timeout: Optional[float]) -> Optional[bytes]:
    """Lee una tecla o secuencia ANSI; None significa timeout."""
    try:
        ready, _, _ = select.select([fd], [], [], timeout)
    except (OSError, ValueError):
        return b""
    if not ready:
        return None
    try:
        data = os.read(fd, 1)
    except OSError:
        return b""
    if not data:
        return b""
    if data != b"\x1b":
        return data

    chunks = [data]
    deadline = time.monotonic() + 0.04
    while time.monotonic() < deadline:
        try:
            ready, _, _ = select.select([fd], [], [], 0.01)
        except (OSError, ValueError):
            break
        if not ready:
            break
        try:
            chunks.append(os.read(fd, 1))
        except OSError:
            break
        sequence = b"".join(chunks)
        if sequence.startswith(b"\x1b[<") and sequence.endswith((b"M", b"m")):
            break
        if not sequence.startswith(b"\x1b[<") and len(sequence) >= 8:
            break
        if len(sequence) >= 32:
            break
    return b"".join(chunks)


@contextlib.contextmanager
def _menu_terminal() -> Iterator[int]:
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    tty.setcbreak(fd)
    sys.stdout.write("\033[?1049h\033[?1000h\033[?1006h\033[?25l")
    sys.stdout.flush()
    try:
        yield fd
    finally:
        sys.stdout.write("\033[?1006l\033[?1000l\033[?25h\033[?1049l")
        sys.stdout.flush()
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _menu_draw(
    title: str,
    items: list[MenuItem],
    header: Optional[list[str]],
    footer: Optional[str],
    selected: int,
    timeout: Optional[float],
) -> dict[int, int]:
    columns, _ = shutil.get_terminal_size((80, 24))
    width = max(48, min(columns - 2, 100))
    inner = width - 2
    content_width = width - 4

    def box_line(text: str = "", style: Optional[str] = None) -> str:
        clipped = text[:content_width].ljust(content_width)
        if style:
            clipped = f"{style}{clipped}\033[0m"
        return "║ " + clipped + " ║"

    out = ["╔" + "═" * inner + "╗"]
    out.append(box_line("  " + title))
    out.append("╠" + "═" * inner + "╣")
    if header:
        for line in header:
            out.append(box_line("  " + line))
        out.append("╟" + "─" * inner + "╢")

    rows: dict[int, int] = {}
    for index, item in enumerate(items):
        prefix = "▶ " if index == selected else "  "
        shortcut = f"{item.shortcut}) " if item.shortcut else ""
        hint = item.hint
        available = max(1, content_width - len(prefix) - len(shortcut) - len(hint) - 1)
        label = item.label
        if len(label) > available:
            label = label[: max(1, available - 1)] + "…"
        text = prefix + shortcut + label
        if hint:
            text += " " * max(1, content_width - len(text) - len(hint)) + hint
        text = text[:content_width].ljust(content_width)
        if not item.enabled:
            style = "\033[2m"
        elif index == selected:
            style = "\033[7m"
        else:
            style = None
        out.append("║ " + (f"{style}{text}\033[0m" if style else text) + " ║")
        rows[len(out)] = index

    out.append("╟" + "─" * inner + "╢")
    default_footer = "↑/↓ mover · Enter seleccionar · clic de ratón · q salir"
    if timeout is not None and timeout > 0:
        default_footer += f" · bloqueo {timeout}s"
    out.append(box_line("  " + (footer or default_footer)))
    out.append("╚" + "═" * inner + "╝")
    clear_screen()
    sys.stdout.write("\n".join(out) + "\n")
    sys.stdout.flush()
    return rows


def _fallback_menu(
    ui: UI, title: str, items: list[MenuItem], header: Optional[list[str]]
) -> Any:
    print(title)
    for line in header or []:
        print(f"  {line}")
    for index, item in enumerate(items, start=1):
        state = "" if item.enabled else " (no disponible)"
        shortcut = f" [{item.shortcut}]" if item.shortcut else ""
        print(f"  {index}) {item.label}{state}{shortcut}")
    while True:
        choice = ui.ask("Opción: ").strip().lower()
        if choice in ("q", "salir"):
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(items):
            item = items[int(choice) - 1]
            if item.enabled:
                return item.value
        for item in items:
            if item.enabled and item.shortcut and choice == item.shortcut.lower():
                return item.value
        ui.warn("Opción no válida.")


def select_menu(
    ui: UI,
    title: str,
    items: list[MenuItem],
    header: Optional[list[str]] = None,
    footer: Optional[str] = None,
    timeout: Optional[float] = None,
    initial: Optional[int] = None,
) -> Any:
    """Menú interactivo con flechas, atajos y ratón.

    Devuelve el value del ítem elegido, None al cancelar, o MENU_TIMEOUT.
    """
    if not items:
        return None
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return _fallback_menu(ui, title, items, header)

    enabled = [index for index, item in enumerate(items) if item.enabled]
    if not enabled:
        return None
    if initial is None or initial not in enabled:
        selected = enabled[0]
    else:
        selected = initial

    def move(delta: int) -> None:
        nonlocal selected
        current = selected
        for _ in range(len(items)):
            current = (current + delta) % len(items)
            if items[current].enabled:
                selected = current
                return

    with _menu_terminal() as fd:
        while True:
            rows = _menu_draw(
                title, items, header, footer, selected, timeout
            )
            key = _read_menu_key(fd, timeout if timeout and timeout > 0 else None)
            if key is None:
                return MENU_TIMEOUT
            if key == b"":
                return None
            if key in (b"\r", b"\n"):
                if items[selected].enabled:
                    return items[selected].value
                continue
            if key in (b"q", b"Q", b"\x1b"):
                return None
            if key in (b"\x1b[A", b"\x1bOA", b"k", b"K"):
                move(-1)
                continue
            if key in (b"\x1b[B", b"\x1bOB", b"j", b"J"):
                move(1)
                continue
            if key in (b"\x1b[H", b"\x1b[1~", b"\x1b[7~"):
                selected = enabled[0]
                continue
            if key in (b"\x1b[F", b"\x1b[4~", b"\x1b[8~"):
                selected = enabled[-1]
                continue
            if key in (b"\x1b[5~",):
                move(-5)
                continue
            if key in (b"\x1b[6~",):
                move(5)
                continue
            if key in (b"\x03",):
                raise KeyboardInterrupt
            if key.startswith(b"\x1b[<"):
                match = re.match(rb"\x1b\[<(\d+);(\d+);(\d+)([Mm])", key)
                if match:
                    button = int(match.group(1))
                    y = int(match.group(3))
                    final = match.group(4)
                    if button & 64:
                        move(-1 if button == 64 else 1)
                        continue
                    if (button & 3) == 0 and final == b"M":
                        index = rows.get(y)
                        if index is not None and items[index].enabled:
                            selected = index
                            return items[index].value
                continue
            try:
                text = key.decode("utf-8", "ignore").lower()
            except Exception:
                text = ""
            # Los atajos explícitos tienen prioridad sobre el índice numérico:
            # en la sesión "5" cierra, aunque sea el quinto ítem visual.
            for item in items:
                if item.enabled and item.shortcut and text == item.shortcut.lower():
                    return item.value
            if key.isdigit() and key != b"0":
                index = int(key) - 1
                if 0 <= index < len(items) and items[index].enabled:
                    return items[index].value


@dataclasses.dataclass
class Wallet:
    name: str
    directory: Path
    wallet_file: Path
    keys_file: Path
    meta: dict[str, Any] = dataclasses.field(default_factory=dict)


def validate_wallet_name(name: str) -> str:
    name = (name or "").strip()
    if not name:
        raise BunkerError("El nombre no puede estar vacío")
    if not WALLET_NAME_RE.fullmatch(name):
        raise BunkerError(
            "Nombre inválido: usa 1-64 caracteres alfanuméricos, punto, guion o "
            "guion bajo, empezando por letra o número"
        )
    if name.endswith(".keys"):
        raise BunkerError("El nombre no puede terminar en .keys")
    return name


def wallet_paths(data_dir: Path, name: str) -> tuple[Path, Path, Path]:
    directory = data_dir / name
    return directory, directory / name, directory / f"{name}.keys"


def read_meta(directory: Path) -> dict[str, Any]:
    path = directory / "meta.json"
    if path.is_symlink():
        return {}
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def write_meta(
    directory: Path,
    name: str,
    network: str,
    seed_confirmed: bool = False,
    watch_only: bool = False,
) -> None:
    meta = {
        "name": name,
        "network": network,
        "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "seed_confirmed": bool(seed_confirmed),
        "watch_only": bool(watch_only),
        "app": APP_NAME,
        "version": VERSION,
    }
    path = directory / "meta.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(meta, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            path.unlink()
        raise


def update_meta(directory: Path, **updates: Any) -> None:
    """Actualiza meta.json de forma atómica (0600) sin tocar otros campos."""
    meta = read_meta(directory)
    meta.update(updates)
    path = directory / "meta.json"
    fd, temp_name = tempfile.mkstemp(
        prefix=".meta-", suffix=".tmp", dir=str(directory)
    )
    temp_path = Path(temp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(meta, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(OSError):
            temp_path.unlink()
        raise


def _is_regular_file_no_symlink(path: Path) -> bool:
    try:
        st = os.stat(path, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _is_real_dir_no_symlink(path: Path) -> bool:
    try:
        st = os.stat(path, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode)


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def load_wallet(data_dir: Path, name: str) -> Wallet:
    directory, wallet_file, keys_file = wallet_paths(data_dir, name)
    if (
        not _is_real_dir_no_symlink(directory)
        or not _is_under(directory, data_dir)
        or not _is_regular_file_no_symlink(keys_file)
        or not _is_regular_file_no_symlink(wallet_file)
    ):
        raise BunkerError(f"La wallet {name!r} no existe o está incompleta")
    return Wallet(
        name=name,
        directory=directory,
        wallet_file=wallet_file,
        keys_file=keys_file,
        meta=read_meta(directory),
    )


def list_wallets(data_dir: Path) -> list[Wallet]:
    wallets: list[Wallet] = []
    try:
        with os.scandir(data_dir) as iterator:
            entries = sorted(
                [entry for entry in iterator if entry.is_dir(follow_symlinks=False)],
                key=lambda entry: entry.name.casefold(),
            )
    except OSError as exc:
        raise BunkerError(f"No se pudo leer {data_dir}: {exc}") from exc
    for entry in entries:
        if entry.name.startswith(".") or not WALLET_NAME_RE.fullmatch(entry.name):
            continue
        directory = Path(entry.path)
        if not _is_under(directory, data_dir):
            continue
        _, wallet_file, keys_file = wallet_paths(data_dir, entry.name)
        if _is_regular_file_no_symlink(wallet_file) and _is_regular_file_no_symlink(
            keys_file
        ):
            meta = read_meta(directory)
            network = meta.get("network")
            if network is not None and network not in NETWORKS:
                meta = dict(meta)
                meta.pop("network", None)
            wallets.append(
                Wallet(
                    name=entry.name,
                    directory=directory,
                    wallet_file=wallet_file,
                    keys_file=keys_file,
                    meta=meta,
                )
            )
    return wallets


def parse_xmr_amount(text: str) -> int:
    raw = (text or "").strip()
    if not raw:
        raise BunkerError("El monto está vacío")
    if "," in raw:
        raise BunkerError(
            "Usa punto como separador decimal (1.5). Las comas se rechazan para "
            "evitar confundir 1,5 con 1,000."
        )
    try:
        value = decimal.Decimal(raw)
    except (decimal.InvalidOperation, ValueError) as exc:
        raise BunkerError(f"Monto inválido: {text!r}") from exc
    if not value.is_finite() or value <= 0:
        raise BunkerError("El monto debe ser mayor que cero")
    if value.adjusted() > 20:
        raise BunkerError("El monto es demasiado grande")
    if value.as_tuple().exponent < -12:
        # Acepta 1.0000000000000 (ceros de relleno), pero no 13 decimales reales.
        value = value.normalize()
        if value.as_tuple().exponent < -12:
            raise BunkerError("Máximo 12 decimales (1 piconero)")
    try:
        with decimal.localcontext() as context:
            context.prec = 50
            atomic_value = value * ATOMIC_UNITS
        if atomic_value != atomic_value.to_integral_value():
            raise BunkerError("El monto tiene más de 12 decimales")
        atomic = int(atomic_value)
    except (decimal.InvalidOperation, decimal.Overflow, ValueError) as exc:
        raise BunkerError("El monto está fuera de rango") from exc
    if atomic <= 0:
        raise BunkerError("El monto es demasiado pequeño")
    if atomic > MAX_PICONERO:
        raise BunkerError("El monto supera el máximo representable de Monero")
    return atomic


def format_xmr(atomic: int) -> str:
    try:
        value = decimal.Decimal(int(atomic)) / ATOMIC_UNITS
    except (TypeError, ValueError, decimal.InvalidOperation):
        return "?"
    text = f"{value:.12f}".rstrip("0").rstrip(".")
    return text or "0"


def normalize_address(text: str) -> str:
    value = (text or "").strip()
    if value.lower().startswith("monero:"):
        value = value[7:]
    value = value.split("?", 1)[0].strip()
    if len(value) not in (95, 106):
        raise BunkerError(
            "Dirección inválida: una dirección Monero tiene 95 caracteres "
            "(106 si es integrada)"
        )
    if not BASE58_RE.fullmatch(value):
        raise BunkerError("Dirección inválida: contiene caracteres que no son Base58")
    return value


PAYMENT_ID_RE = re.compile(r"^[0-9a-fA-F]{16}$")
VIEW_KEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def parse_monero_uri(
    text: str,
) -> tuple[str, Optional[int], Optional[str]]:
    """Acepta una dirección o una URI monero: con tx_amount/tx_payment_id.

    No se ignoran parámetros en silencio: lo no soportado se rechaza.
    """
    raw = (text or "").strip()
    if not raw.lower().startswith("monero:"):
        return normalize_address(raw), None, None
    rest = raw[7:]
    address_part, separator, query = rest.partition("?")
    address = normalize_address(address_part)
    if not separator or not query:
        return address, None, None
    params = parse_qs(query, keep_blank_values=True)
    unsupported = sorted(set(params) - {"tx_amount", "tx_payment_id"})
    if unsupported:
        raise BunkerError(
            "Parámetros de URI no soportados: " + ", ".join(unsupported)
        )
    amount: Optional[int] = None
    payment_id: Optional[str] = None
    if "tx_amount" in params:
        values = params["tx_amount"]
        if len(values) != 1 or not values[0].strip():
            raise BunkerError("tx_amount inválido en la URI")
        amount = parse_xmr_amount(values[0])
    if "tx_payment_id" in params:
        values = params["tx_payment_id"]
        if len(values) != 1 or not PAYMENT_ID_RE.fullmatch(values[0].strip()):
            raise BunkerError(
                "tx_payment_id debe ser un payment ID hexadecimal de 16 caracteres"
            )
        payment_id = values[0].strip().lower()
        if len(address) == 106:
            raise BunkerError(
                "La dirección ya es integrada y la URI también trae tx_payment_id; "
                "no se pueden usar ambos a la vez"
            )
    return address, amount, payment_id


def wallet_is_watch_only(wallet: Wallet) -> bool:
    return wallet.meta.get("watch_only") is True


def outbox_dir(settings: Settings) -> Path:
    path = settings.data_dir / "outbox"
    path.mkdir(mode=0o700, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o700)
    return path


def write_tx_payload(
    settings: Settings, prefix: str, wallet: Wallet, payload: dict[str, Any]
) -> Path:
    directory = outbox_dir(settings)
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base_name = f"{prefix}_{wallet.name}_{stamp}"
    path = directory / f"{base_name}.json"
    counter = 1
    while path.exists():
        path = directory / f"{base_name}_{counter}.json"
        counter += 1
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            path.unlink()
        raise
    return path


def resolve_tx_path(settings: Settings, text: str) -> Path:
    raw = (text or "").strip()
    if not raw:
        raise BunkerError("Falta la ruta del archivo de transacción")
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = outbox_dir(settings) / path
    if path.is_symlink():
        raise BunkerError(f"El archivo de transacción no puede ser un symlink: {path}")
    path = path.resolve()
    if not path.is_file():
        raise BunkerError(f"No existe o no es un archivo regular: {path}")
    if path.stat().st_size > 10 * 1024 * 1024:
        raise BunkerError("El archivo de transacción es demasiado grande")
    return path


def read_tx_payload(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        raise BunkerError(f"No se pudo leer {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise BunkerError("El archivo de transacción no contiene un objeto JSON")
    return data


def shorten(text: str, left: int = 14, right: int = 10) -> str:
    if len(text) <= left + right + 3:
        return text
    return f"{text[:left]}...{text[-right:]}"


# ---------------------------------------------------------------------------
# Dependencias y seguridad del volumen
# ---------------------------------------------------------------------------


def _check_binary_integrity(path: Path, friendly_name: str) -> str:
    try:
        st = path.stat()
    except OSError as exc:
        raise DependencyError(f"No se pudo leer {friendly_name}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise DependencyError(f"{friendly_name} no es un archivo regular: {path}")
    if st.st_uid not in (0, os.geteuid()):
        raise DependencyError(
            f"{friendly_name} pertenece al uid {st.st_uid}, no a root ni al usuario "
            f"actual: {path}"
        )
    if st.st_mode & 0o022:
        raise DependencyError(
            f"{friendly_name} es escribible por grupo u otros "
            f"({oct(st.st_mode & 0o777)}): {path}"
        )
    if not os.access(path, os.X_OK):
        raise DependencyError(f"{friendly_name} no es ejecutable: {path}")
    return str(path.resolve())


def resolve_binary(name_or_path: str, friendly_name: str) -> str:
    candidate = shutil.which(name_or_path)
    if candidate:
        return _check_binary_integrity(Path(candidate), friendly_name)
    path = Path(name_or_path).expanduser()
    if path.is_file():
        return _check_binary_integrity(path, friendly_name)
    # Instalación local de --install-deps (sin root).
    if "/" not in name_or_path:
        for base in (
            Path(__file__).resolve().parent / "bin",
            Path.home() / ".local" / "opt" / "linux-wallet-bunker-monero",
            Path.home() / ".local" / "bin",
        ):
            candidate_path = base / name_or_path
            if candidate_path.is_file():
                return _check_binary_integrity(candidate_path, friendly_name)
    raise DependencyError(
        f"No se encontró {friendly_name} ({name_or_path!r}). "
        "Ejecuta ./bunker.py --install-deps o instala el paquete oficial de Monero CLI "
        "y verifica su firma."
    )


def resolve_dependencies(settings: Settings, ui: UI) -> None:
    settings.rpc_binary = resolve_binary(settings.rpc_binary, "monero-wallet-rpc")
    try:
        result = subprocess.run(
            [settings.rpc_binary, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        output = (result.stdout or "") + (result.stderr or "")
        first_line = next(
            (line.strip() for line in output.splitlines() if line.strip()), ""
        )
        if result.returncode != 0 and not first_line:
            raise DependencyError(
                f"{settings.rpc_binary} no se pudo ejecutar correctamente"
            )
        settings.monero_version = first_line
    except (OSError, subprocess.SubprocessError) as exc:
        raise DependencyError(
            f"No se pudo ejecutar {settings.rpc_binary}: {exc}"
        ) from exc

    qrencode: Optional[str] = shutil.which(settings.qrencode_binary)
    if not qrencode:
        candidate = Path(settings.qrencode_binary).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            qrencode = str(candidate)
    if qrencode:
        try:
            qrencode = _check_binary_integrity(Path(qrencode), "qrencode")
        except DependencyError as exc:
            ui.warn(f"qrencode no es confiable y se desactiva: {exc}")
            qrencode = None
    settings.qrencode_path = qrencode
    if not qrencode:
        ui.warn(
            "qrencode no está instalado o no es confiable: se mostrará la dirección, "
            "pero no el QR. En Debian/Ubuntu: sudo apt install qrencode"
        )

    if settings.rpc_tls:
        settings.openssl_path = resolve_binary(settings.openssl_binary, "openssl")
    else:
        settings.openssl_path = None
        ui.warn(
            "TLS del RPC desactivado por --no-rpc-tls: la contraseña y la semilla "
            "viajan en HTTP plano por loopback."
        )


@dataclasses.dataclass
class MountEntry:
    mount_point: Path
    fstype: str
    source: str
    major_minor: str


_MOUNTINFO_ESCAPE_RE = re.compile(r"\\([0-7]{3})")


def _unescape_mountinfo(value: str) -> str:
    return _MOUNTINFO_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), value)


def read_mountinfo() -> list[MountEntry]:
    """Lee /proc/self/mountinfo sin depender de binarios externos."""
    entries: list[MountEntry] = []
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.rstrip("\n").split(" ")
                try:
                    separator = parts.index("-")
                except ValueError:
                    continue
                if separator + 3 >= len(parts):
                    continue
                try:
                    entries.append(
                        MountEntry(
                            mount_point=Path(_unescape_mountinfo(parts[4])),
                            fstype=parts[separator + 1],
                            source=_unescape_mountinfo(parts[separator + 2]),
                            major_minor=parts[2],
                        )
                    )
                except (IndexError, ValueError):
                    continue
    except OSError:
        return []
    return entries


def mount_info(path: Path) -> Optional[MountEntry]:
    """Devuelve la entrada de montaje más específica que contiene path."""
    try:
        target = Path(path).resolve()
    except OSError:
        target = Path(path)
    best: Optional[MountEntry] = None
    for entry in read_mountinfo():
        try:
            target.relative_to(entry.mount_point)
        except ValueError:
            continue
        if best is None or len(entry.mount_point.parts) > len(best.mount_point.parts):
            best = entry
    return best


def _dm_uuid(major_minor: str, sys_root: Path = Path("/sys")) -> Optional[str]:
    try:
        return (
            (sys_root / "dev" / "block" / major_minor / "dm" / "uuid")
            .read_text(encoding="ascii", errors="replace")
            .strip()
        )
    except OSError:
        return None


def _has_dm_crypt(
    major_minor: str,
    depth: int = 0,
    seen: Optional[set[str]] = None,
    sys_root: Path = Path("/sys"),
) -> bool:
    """Busca un ancestro dm-crypt (LUKS/VeraCrypt) en el árbol de dispositivos.

    Un volumen LVM normal también aparece como /dev/mapper/..., pero su uuid
    empieza por LVM-, no por CRYPT-. Si LUKS está debajo de LVM, el dispositivo
    dm-crypt aparece en /sys/dev/block/<dev>/slaves y se detecta recursivamente.
    """
    if seen is None:
        seen = set()
    if major_minor in seen or depth > 8:
        return False
    seen.add(major_minor)
    uuid = _dm_uuid(major_minor, sys_root)
    if uuid and uuid.upper().startswith("CRYPT-"):
        return True
    slaves = sys_root / "dev" / "block" / major_minor / "slaves"
    try:
        children = list(slaves.iterdir())
    except OSError:
        return False
    for child in children:
        try:
            child_major_minor = (
                (sys_root / "class" / "block" / child.name / "dev")
                .read_text(encoding="ascii", errors="replace")
                .strip()
            )
        except OSError:
            continue
        if _has_dm_crypt(child_major_minor, depth + 1, seen, sys_root):
            return True
    return False


def encryption_status(path: Path) -> tuple[bool, str]:
    entry = mount_info(path)
    if entry is None:
        return False, "no se pudo determinar el punto de montaje (/proc/self/mountinfo)"
    description = f"{entry.source} ({entry.fstype})"
    if entry.fstype in {
        "fuse.gocryptfs",
        "fuse.cryfs",
        "fuse.encfs",
        "fuse.veracrypt",
        "ecryptfs",
    }:
        return True, description
    if "crypto" in entry.fstype.lower():
        return True, description
    uuid = _dm_uuid(entry.major_minor)
    if uuid:
        description += f" [{uuid}]"
        if uuid.upper().startswith("CRYPT-"):
            return True, description
        # LVM/otros device-mapper: puede haber LUKS debajo.
        if _has_dm_crypt(entry.major_minor):
            return True, description + " (dm-crypt en un ancestro)"
        return False, description + " (device-mapper sin dm-crypt)"
    if _has_dm_crypt(entry.major_minor):
        return True, description + " (dm-crypt en un ancestro)"
    return False, description


_FORBIDDEN_DATA_DIRS = {
    Path("/"),
    Path("/etc"),
    Path("/usr"),
    Path("/var"),
    Path("/boot"),
    Path("/dev"),
    Path("/proc"),
    Path("/sys"),
    Path("/home"),
    Path("/root"),
}


def ensure_data_dir(settings: Settings) -> None:
    path = settings.data_dir
    if path == Path("/") or path in _FORBIDDEN_DATA_DIRS or path == Path.home():
        raise BunkerError(
            f"Rechazado: {path} es un directorio del sistema o el home del usuario. "
            "Usa un subdirectorio dedicado dentro del volumen cifrado."
        )
    if len(path.parts) < 2:
        raise BunkerError(f"Rechazado: {path} es demasiado amplio")
    if path.is_symlink():
        raise BunkerError(
            f"El data-dir {path} es un symlink. Usa la ruta real del volumen cifrado."
        )
    if not path.exists():
        if not settings.init_data_dir:
            raise BunkerError(
                f"El data-dir {path} no existe. Monta el volumen cifrado y crea el "
                "directorio, o usa --init-data-dir si el punto de montaje ya existe."
            )
        if not path.parent.exists():
            raise BunkerError(
                f"El directorio padre {path.parent} no existe. Monta el volumen "
                "cifrado antes de crearlo; no se crearán mountpoints en el disco raíz."
            )
        try:
            path.mkdir(mode=0o700)
        except OSError as exc:
            raise BunkerError(f"No se pudo crear {path}: {exc}") from exc
    if not path.is_dir():
        raise BunkerError(f"{path} no es un directorio")
    try:
        st = path.stat()
    except OSError as exc:
        raise BunkerError(f"No se pudo leer {path}: {exc}") from exc
    if st.st_uid != os.geteuid():
        raise BunkerError(
            f"El data-dir {path} pertenece al uid {st.st_uid}, no al usuario actual "
            f"({os.geteuid()}). Corrige la propiedad antes de continuar."
        )
    if st.st_mode & 0o077:
        try:
            os.chmod(path, 0o700)
            st = path.stat()
        except OSError as exc:
            raise BunkerError(
                f"El data-dir {path} tiene permisos {oct(st.st_mode & 0o777)} y no se "
                f"pudo corregir a 0700: {exc}"
            ) from exc
    if st.st_mode & 0o077:
        raise BunkerError(
            f"El data-dir {path} debe tener permisos 0700, no {oct(st.st_mode & 0o777)}"
        )
    probe = path / f".bunker-write-test-{os.getpid()}-{secrets.token_hex(4)}"
    try:
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        probe.unlink()
    except OSError as exc:
        raise BunkerError(f"No se puede escribir en {path}: {exc}") from exc


def check_config_file_security(path: Path) -> None:
    """El archivo de configuración no debe ser de otro usuario ni escribible."""
    if not path.exists():
        return
    if path.is_symlink():
        raise ConfigError(f"{path} es un symlink; usa un archivo de configuración real")
    try:
        st = path.stat()
    except OSError as exc:
        raise ConfigError(f"No se pudo leer {path}: {exc}") from exc
    if st.st_uid != os.geteuid():
        raise ConfigError(
            f"{path} pertenece al uid {st.st_uid}, no al usuario actual ({os.geteuid()})"
        )
    if st.st_mode & 0o022:
        raise ConfigError(
            f"{path} es escribible por grupo u otros ({oct(st.st_mode & 0o777)}); "
            "corrige los permisos a 0600 o 0644 propiedad del usuario"
        )


def check_encryption(settings: Settings, ui: UI) -> None:
    encrypted, description = encryption_status(settings.data_dir)
    if encrypted:
        return
    ui.warn("El directorio de datos NO parece estar en un volumen cifrado:")
    ui.warn(f"  {settings.data_dir} -> {description}")
    ui.warn(
        "Si este equipo o el USB se pierde, las claves de las wallets quedan expuestas."
    )
    if settings.allow_unencrypted:
        ui.warn("Continuando porque se pasó --allow-unencrypted (solo pruebas).")
        return
    if not sys.stdin.isatty():
        raise BunkerError(
            "Volumen no cifrado y sin terminal interactiva. Usa un volumen cifrado "
            "o --allow-unencrypted para pruebas."
        )
    answer = ui.ask("Escribe ENTENDIDO para continuar de todos modos: ")
    if answer.upper() != "ENTENDIDO":
        raise UserCancelled("Operación cancelada: usa un volumen cifrado")


def acquire_lock(settings: Settings) -> Optional[int]:
    if fcntl is None:
        return None
    path = settings.data_dir / ".bunker.lock"
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise BunkerError(f"No se pudo crear el bloqueo {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
    except OSError as exc:
        os.close(fd)
        raise BunkerError(f"No se pudo inspeccionar el bloqueo {path}: {exc}") from exc
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_uid != os.geteuid()
        or st.st_nlink != 1
    ):
        os.close(fd)
        raise BunkerError(
            f"El bloqueo {path} no es un archivo regular del usuario actual "
            "(posible symlink/hardlink). Elimínalo manualmente si es legítimo."
        )
    with contextlib.suppress(OSError):
        os.fchmod(fd, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        raise BunkerError(
            "Otra instancia de Linux Wallet Bunker está usando este data-dir. "
            "Cierra la otra sesión antes de continuar."
        ) from exc
    try:
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
    except OSError:
        pass
    return fd


def release_lock(fd: Optional[int]) -> None:
    if fd is None:
        return
    with contextlib.suppress(OSError):
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
    with contextlib.suppress(OSError):
        os.close(fd)


# ---------------------------------------------------------------------------
# HTTP Digest para monero-wallet-rpc
# ---------------------------------------------------------------------------


def parse_digest_challenge(header: str) -> dict[str, str]:
    first = (header or "").split(", Digest ")[0].strip()
    if first.lower().startswith("digest "):
        first = first[7:].strip()
    params: dict[str, str] = {}
    for match in DIGEST_PARAM_RE.finditer(first):
        key = match.group(1).lower()
        value = match.group(2) if match.group(2) is not None else match.group(3)
        params[key] = value
    return params


def build_digest_header(
    username: str,
    password: str,
    method: str,
    uri: str,
    challenge: dict[str, str],
    cnonce: Optional[str] = None,
    nc: str = "00000001",
) -> str:
    realm = challenge.get("realm", "")
    nonce = challenge.get("nonce", "")
    if not realm or not nonce:
        raise BunkerError("Desafío HTTP Digest incompleto")
    algorithm = challenge.get("algorithm", "MD5")
    qop_value = challenge.get("qop")
    qop = qop_value.split(",")[0].strip() if qop_value else ""
    if cnonce is None:
        cnonce = base64.b64encode(os.urandom(16).hex().encode("ascii")).decode("ascii")

    def md5(text: str) -> str:
        return hashlib.md5(text.encode("utf-8")).hexdigest()

    ha1 = md5(f"{username}:{realm}:{password}")
    if algorithm.lower() == "md5-sess":
        ha1 = md5(f"{ha1}:{nonce}:{cnonce}")
    ha2 = md5(f"{method}:{uri}")
    if qop:
        response = md5(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
    else:
        response = md5(f"{ha1}:{nonce}:{ha2}")

    parts = [
        f'username="{username}"',
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{uri}"',
        f'cnonce="{cnonce}"',
        f"nc={nc}",
    ]
    if qop:
        parts.append(f"qop={qop}")
    parts.append(f'response="{response}"')
    if challenge.get("opaque"):
        parts.append(f'opaque="{challenge["opaque"]}"')
    if algorithm:
        parts.append(f"algorithm={algorithm}")
    return "Digest " + ", ".join(parts)


# ---------------------------------------------------------------------------
# Cliente RPC
# ---------------------------------------------------------------------------


def _child_preexec() -> None:
    """Ajustes del hijo antes de exec: sin core dumps y muerte con el padre."""
    if resource is not None:
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (OSError, ValueError):
            pass
    if _LIBC is not None:
        try:
            PR_SET_PDEATHSIG = 1
            PR_SET_DUMPABLE = 4
            _LIBC.prctl(PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0)
            _LIBC.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
        except (OSError, AttributeError):
            pass


class MoneroRPC:
    """Sesión local de monero-wallet-rpc con autenticación Digest."""

    def __init__(self, settings: Settings, wallet_dir: Path, filename: str):
        self.settings = settings
        self.wallet_dir = Path(wallet_dir).resolve()
        self.filename = filename
        self.port: Optional[int] = None
        self.process: Optional[subprocess.Popen[str]] = None
        self._conn: Optional[http.client.HTTPConnection] = None
        self._tmpdir: Optional[Path] = None
        self._config_path: Optional[Path] = None
        self._rpc_user = "bunker"
        self._rpc_password = secrets.token_urlsafe(32)
        self._output: deque[str] = deque(maxlen=400)
        self._ready = threading.Event()
        self._auth_failed = threading.Event()
        self._reader: Optional[threading.Thread] = None
        self._timeout = 60.0
        self._closed = False
        self._closing = False
        self._ssl_context: Optional[ssl.SSLContext] = None
        self._tls_fingerprint: Optional[bytes] = None
        self._tls_cert_path: Optional[Path] = None
        self._tls_key_path: Optional[Path] = None

    # -- ciclo de vida ----------------------------------------------------

    def start(self) -> None:
        if self._closed:
            raise BunkerError("La sesión RPC ya está cerrada")
        try:
            self._start_process()
            self._wipe_config()
            self._wipe_tls_files()
            self._connect()
        except BaseException:
            self.close()
            raise

    def _start_process(self) -> None:
        shm = Path("/dev/shm")
        if not shm.is_dir() or not os.access(shm, os.W_OK):
            raise BunkerError(
                "Se requiere /dev/shm para la configuración efímera del RPC. "
                "No se usará /tmp porque podría persistir en disco."
            )
        self._tmpdir = Path(tempfile.mkdtemp(prefix="bunker-rpc-", dir=str(shm)))
        with contextlib.suppress(OSError):
            os.chmod(self._tmpdir, 0o700)
        if any(char in str(self.wallet_dir) for char in "\n\r\x00#\"'\\"):
            raise BunkerError(
                "La ruta del data-dir contiene caracteres no permitidos en la "
                "configuración del RPC (#, comillas, barra invertida o saltos de línea)"
            )
        if self.settings.daemon_address and any(
            char in self.settings.daemon_address for char in "\n\r\x00#\"'\\"
        ):
            raise BunkerError("daemon_address contiene caracteres no permitidos")
        self._config_path = self._tmpdir / "rpc.conf"
        self.port = _pick_free_port()

        if not self.settings.offline and not self.settings.daemon_address:
            raise BunkerError("Falta daemon_address y no estás en modo --offline")
        lines = [
            f"wallet-dir={self.wallet_dir}",
            "rpc-bind-ip=127.0.0.1",
            "rpc-use-ipv6=0",
            f"rpc-bind-port={self.port}",
            f"rpc-login={self._rpc_user}:{self._rpc_password}",
            "log-file=/dev/null",
        ]
        lines.extend(daemon_config_lines(self.settings))
        if self.settings.network == "stagenet":
            lines.append("stagenet=1")
        elif self.settings.network == "testnet":
            lines.append("testnet=1")
        lines.extend(self._prepare_tls())

        self._write_private(self._config_path, "\n".join(lines) + "\n")
        env = dict(os.environ)
        env.setdefault("LC_ALL", "C")
        config_fd: Optional[int] = None
        started = False
        try:
            config_fd = os.open(self._config_path, os.O_RDONLY)
            os.set_inheritable(config_fd, True)
            self.process = subprocess.Popen(
                [
                    self.settings.rpc_binary,
                    "--config-file",
                    f"/proc/self/fd/{config_fd}",
                ],
                cwd=str(self._tmpdir),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                close_fds=True,
                pass_fds=(config_fd,),
                start_new_session=True,
                preexec_fn=_child_preexec if sys.platform.startswith("linux") else None,
            )
            started = True
        except OSError as exc:
            raise BunkerError(
                f"No se pudo iniciar monero-wallet-rpc: {exc}"
            ) from exc
        finally:
            if config_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(config_fd)
            if started:
                # El hijo ya tiene el fd heredado. No sobrescribimos el inode:
                # el hijo lo leerá a través de /proc/self/fd/N. Solo quitamos
                # el nombre de /dev/shm.
                if self._config_path is not None:
                    with contextlib.suppress(OSError):
                        self._config_path.unlink()
                    self._config_path = None
            else:
                self._wipe_config()
        self._reader = threading.Thread(target=self._read_output, daemon=True)
        self._reader.start()

        deadline = time.monotonic() + self.settings.startup_timeout
        while time.monotonic() < deadline:
            if self._ready.is_set():
                return
            if self.process.poll() is not None:
                break
            time.sleep(0.1)
        if self._ready.is_set():
            return
        tail = "\n".join(list(self._output)[-10:])
        if self._auth_failed.is_set() or "invalid password" in tail.lower():
            raise AuthError("Contraseña incorrecta o wallet ilegible")
        raise BunkerError(
            "monero-wallet-rpc no llegó a iniciar. Últimas líneas:\n"
            f"{tail or '(sin salida)'}"
        )

    def _read_output(self) -> None:
        if not self.process or not self.process.stdout:
            return
        try:
            for line in self.process.stdout:
                line = line.rstrip("\n")
                self._output.append(line)
                lowered = line.lower()
                if "starting wallet rpc server" in lowered:
                    self._ready.set()
                if "invalid password" in lowered or "invalid_password" in lowered:
                    self._auth_failed.set()
        except (OSError, ValueError):
            return

    def _new_connection(self) -> http.client.HTTPConnection:
        if self.port is None:
            raise BunkerError("El puerto RPC no está definido")
        if self.settings.rpc_tls:
            if self._ssl_context is None or self._tls_fingerprint is None:
                raise BunkerError("TLS está activo pero falta el contexto/certificado")
            connection: http.client.HTTPConnection = http.client.HTTPSConnection(
                "127.0.0.1",
                int(self.port),
                timeout=self._timeout,
                context=self._ssl_context,
            )
            connection.connect()
            peer_cert = connection.sock.getpeercert(binary_form=True)
            if (
                not peer_cert
                or hashlib.sha256(peer_cert).digest() != self._tls_fingerprint
            ):
                connection.close()
                raise TLSPinError(
                    "El certificado TLS del RPC local no coincide con el generado. "
                    "Posible impostor en el puerto; sesión abortada."
                )
            return connection
        return http.client.HTTPConnection(
            "127.0.0.1", int(self.port), timeout=self._timeout
        )

    def _connect(self) -> None:
        last_error: Optional[BaseException] = None
        for _ in range(50):
            try:
                self._close_connection()
                self._set_timeout(5)
                self._conn = self._new_connection()
                self.rpc("get_version", timeout=5)
                if self.process is None or self.process.poll() is not None:
                    raise BunkerError(
                        "monero-wallet-rpc terminó durante la conexión; otro proceso "
                        "pudo ocupar el puerto"
                    )
                self._set_timeout(60)
                return
            except TLSPinError:
                self._close_connection()
                raise
            except (BunkerError, OSError, http.client.HTTPException) as exc:
                last_error = exc
                self._close_connection()
                time.sleep(0.1)
        raise BunkerError(
            f"No se pudo conectar al RPC local: {last_error}"
        )

    def close(self) -> None:
        if self._closed or self._closing:
            return
        self._closing = True
        old_mask: Optional[set[signal.Signals]] = None
        try:
            if hasattr(signal, "pthread_sigmask"):
                with contextlib.suppress(ValueError, OSError):
                    old_mask = signal.pthread_sigmask(
                        signal.SIG_BLOCK,
                        {signal.SIGINT, signal.SIGTERM, signal.SIGHUP},
                    )
            try:
                if (
                    self._conn is not None
                    and self.process is not None
                    and self.process.poll() is None
                ):
                    with contextlib.suppress(Exception):
                        self.rpc("close_wallet", timeout=15)
            finally:
                self._close_connection()
                process = self.process
                if process is not None and process.poll() is None:
                    with contextlib.suppress(OSError):
                        process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        with contextlib.suppress(OSError):
                            process.kill()
                        with contextlib.suppress(subprocess.TimeoutExpired):
                            process.wait(timeout=5)
                if self._reader is not None and self._reader.is_alive():
                    if self._reader is not threading.current_thread():
                        self._reader.join(timeout=2)
                self._wipe_tmpdir()
        finally:
            self._closed = True
            self._closing = False
            if old_mask is not None:
                with contextlib.suppress(ValueError, OSError):
                    signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)

    # -- secretos temporales ---------------------------------------------

    @staticmethod
    def _write_private(path: Path, text: str) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            with contextlib.suppress(OSError):
                path.unlink()
            raise

    @staticmethod
    def _wipe_file(path: Path) -> None:
        try:
            if path.is_file() and not path.is_symlink():
                size = path.stat().st_size
                with path.open("r+b", buffering=0) as handle:
                    handle.write(os.urandom(max(size, 1)))
                    handle.flush()
                    os.fsync(handle.fileno())
            path.unlink()
        except OSError:
            with contextlib.suppress(OSError):
                path.unlink()

    def _wipe_config(self) -> None:
        if self._config_path is not None:
            self._wipe_file(self._config_path)
            self._config_path = None

    def _prepare_tls(self) -> list[str]:
        if not self.settings.rpc_tls:
            return []
        if not self.settings.openssl_path:
            raise BunkerError("TLS está activo pero no se encontró openssl")
        if self._tmpdir is None:
            raise BunkerError("No hay directorio temporal para TLS")
        tls_dir = self._tmpdir / "tls"
        tls_dir.mkdir(mode=0o700)
        cert = tls_dir / "cert.pem"
        key = tls_dir / "key.pem"
        command = [
            self.settings.openssl_path,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-subj",
            "/CN=127.0.0.1",
        ]
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise BunkerError(f"No se pudo generar el certificado TLS: {exc}") from exc
        if result.returncode != 0 or not cert.is_file() or not key.is_file():
            detail = (result.stderr or result.stdout or "").strip()[:300]
            raise BunkerError(f"openssl no pudo generar el certificado TLS: {detail}")
        with contextlib.suppress(OSError):
            os.chmod(cert, 0o600)
            os.chmod(key, 0o600)
        try:
            pem = cert.read_text(encoding="ascii")
            der = ssl.PEM_cert_to_DER_cert(pem)
        except (OSError, ValueError, ssl.SSLError) as exc:
            raise BunkerError(f"Certificado TLS inválido: {exc}") from exc
        self._tls_fingerprint = hashlib.sha256(der).digest()
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        self._ssl_context = context
        self._tls_cert_path = cert
        self._tls_key_path = key
        return [
            "rpc-ssl=enabled",
            f"rpc-ssl-certificate={cert}",
            f"rpc-ssl-private-key={key}",
        ]

    def _wipe_tls_files(self) -> None:
        for path in (self._tls_cert_path, self._tls_key_path):
            if path is not None:
                self._wipe_file(path)
        self._tls_cert_path = None
        self._tls_key_path = None

    def _wipe_tmpdir(self) -> None:
        self._wipe_config()
        self._wipe_tls_files()
        if self._tmpdir is not None:
            shutil.rmtree(self._tmpdir, ignore_errors=True)
            self._tmpdir = None

    # -- transporte -------------------------------------------------------

    def _set_timeout(self, timeout: float) -> None:
        self._timeout = float(timeout)
        if self._conn is not None:
            self._conn.timeout = float(timeout)
            if self._conn.sock is not None:
                self._conn.sock.settimeout(float(timeout))

    def _close_connection(self) -> None:
        if self._conn is not None:
            with contextlib.suppress(Exception):
                self._conn.close()
            self._conn = None

    def _reset_connection(self) -> None:
        self._close_connection()
        if self.port is not None:
            try:
                self._conn = self._new_connection()
            except (BunkerError, OSError, http.client.HTTPException):
                self._conn = None

    def _http_post(
        self, body: str, authorization: Optional[str] = None
    ) -> tuple[http.client.HTTPResponse, str]:
        if self._conn is None:
            self._reset_connection()
        if self._conn is None:
            raise BunkerError("RPC no conectado")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if authorization:
            headers["Authorization"] = authorization
        self._conn.request("POST", "/json_rpc", body, headers)
        response = self._conn.getresponse()
        text = response.read().decode("utf-8", "replace")
        return response, text

    @staticmethod
    def _challenge_from(response: http.client.HTTPResponse) -> dict[str, str]:
        headers = response.headers.get_all("WWW-Authenticate") or []
        if not headers:
            raise BunkerError("El RPC pidió autenticación sin enviar un desafío")
        return parse_digest_challenge(headers[0])

    def _rpc_once(self, body: str) -> dict[str, Any]:
        authorization: Optional[str] = None
        response: Optional[http.client.HTTPResponse] = None
        text = ""
        for _ in range(4):
            response, text = self._http_post(body, authorization)
            if response.status != 401:
                break
            if response.will_close:
                self._reset_connection()
                authorization = None
                continue
            challenge = self._challenge_from(response)
            authorization = build_digest_header(
                self._rpc_user,
                self._rpc_password,
                "POST",
                "/json_rpc",
                challenge,
            )
        if response is None:
            raise BunkerError("No hubo respuesta del RPC")
        if response.status == 401:
            raise BunkerError(
                "No se pudo autenticar contra monero-wallet-rpc "
                "(revisa que el binario no esté modificado)"
            )
        will_close = bool(response.will_close)
        if response.status != 200:
            raise BunkerError(
                f"monero-wallet-rpc respondió HTTP {response.status}: {text[:200]}"
            )
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise BunkerError("Respuesta JSON inválida del RPC") from exc
        if will_close:
            self._reset_connection()
        error = data.get("error")
        if error:
            if isinstance(error, dict):
                code = error.get("code")
                message = str(error.get("message") or "Error RPC sin detalle")
            else:
                code = None
                message = str(error)
            raise RPCError(code, message)
        result = data.get("result")
        return result if isinstance(result, dict) else {}

    def rpc(
        self,
        method: str,
        params: Optional[dict[str, Any]] = None,
        timeout: Optional[float] = None,
        retry: bool = False,
    ) -> dict[str, Any]:
        if self.process is None or self.process.poll() is not None:
            raise BunkerError(
                "monero-wallet-rpc terminó inesperadamente; la sesión ya no es fiable"
            )
        if self._conn is None:
            raise BunkerError("RPC no conectado")
        if timeout is not None:
            self._set_timeout(timeout)
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": "0", "method": method}
        if params is not None:
            payload["params"] = params
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        attempts = 2 if retry else 1
        last_error: Optional[BaseException] = None
        for attempt in range(attempts):
            try:
                return self._rpc_once(body)
            except (OSError, http.client.HTTPException) as exc:
                last_error = exc
                self._reset_connection()
                if attempt + 1 < attempts:
                    time.sleep(0.2)
                    continue
                break
        raise BunkerError(
            f"Error de comunicación con monero-wallet-rpc: {last_error}"
        )

    # -- operaciones ------------------------------------------------------

    def open_wallet(
        self, filename: str, password: str, timeout: Optional[float] = None
    ) -> dict[str, Any]:
        return self.rpc(
            "open_wallet",
            {"filename": filename, "password": password},
            timeout=timeout or self.settings.startup_timeout,
        )

    def create_wallet(
        self,
        filename: str,
        password: str,
        language: str = "English",
        timeout: float = 300,
    ) -> dict[str, Any]:
        return self.rpc(
            "create_wallet",
            {"filename": filename, "password": password, "language": language},
            timeout=timeout,
        )

    def query_seed(self, timeout: float = 60) -> str:
        result = self.rpc("query_key", {"key_type": "mnemonic"}, timeout=timeout)
        seed = str(result.get("key") or "").strip()
        if not seed:
            raise BunkerError("El RPC no devolvió la semilla mnemónica")
        return seed

    def query_view_key(self, timeout: float = 60) -> str:
        result = self.rpc("query_key", {"key_type": "view_key"}, timeout=timeout)
        view_key = str(result.get("key") or "").strip()
        if not view_key:
            raise BunkerError("El RPC no devolvió la clave de vista")
        return view_key

    def generate_from_keys(
        self,
        filename: str,
        password: str,
        address: str,
        view_key: str,
        restore_height: int = 0,
        language: str = "English",
        timeout: float = 600,
    ) -> dict[str, Any]:
        return self.rpc(
            "generate_from_keys",
            {
                "filename": filename,
                "address": address,
                "viewkey": view_key,
                "password": password,
                "restore_height": int(restore_height),
                "language": language,
                "autosave_current": True,
            },
            timeout=timeout,
        )

    def get_address(self, timeout: float = 60) -> str:
        result = self.rpc("get_address", {"account_index": 0}, timeout=timeout)
        address = str(result.get("address") or "").strip()
        if not address:
            raise BunkerError("El RPC no devolvió una dirección")
        return address

    def get_balance(self, timeout: float = 60) -> dict[str, Any]:
        return self.rpc("get_balance", {"account_index": 0}, timeout=timeout)

    def get_height(self, timeout: float = 60) -> int:
        result = self.rpc("get_height", timeout=timeout)
        try:
            return int(result.get("height", 0))
        except (TypeError, ValueError):
            return 0

    def refresh(self, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.rpc(
            "refresh", timeout=timeout or self.settings.refresh_timeout, retry=False
        )

    def validate_address(
        self, address: str, any_net_type: bool = False, timeout: float = 30
    ) -> dict[str, Any]:
        return self.rpc(
            "validate_address",
            {"address": address, "any_net_type": any_net_type},
            timeout=timeout,
        )

    def restore_wallet(
        self,
        filename: str,
        password: str,
        seed: str,
        restore_height: int = 0,
        language: str = "English",
        timeout: float = 600,
    ) -> dict[str, Any]:
        return self.rpc(
            "restore_deterministic_wallet",
            {
                "filename": filename,
                "password": password,
                "seed": seed,
                "restore_height": int(restore_height),
                "language": language,
                "autosave_current": True,
            },
            timeout=timeout,
        )

    def get_transfers(self, timeout: float = 120) -> dict[str, Any]:
        return self.rpc(
            "get_transfers",
            {
                "in": True,
                "out": True,
                "pending": True,
                "failed": True,
                "pool": True,
                "refresh_pool": True,
                "account_index": 0,
            },
            timeout=timeout,
        )

    def estimate_tx_size(
        self,
        n_inputs: int = 1,
        n_outputs: int = 2,
        ring_size: int = 16,
        rct: bool = True,
        timeout: float = 30,
    ) -> Optional[int]:
        try:
            result = self.rpc(
                "estimate_tx_size_and_weight",
                {
                    "n_inputs": int(n_inputs),
                    "n_outputs": int(n_outputs),
                    "ring_size": int(ring_size),
                    "rct": bool(rct),
                },
                timeout=timeout,
            )
        except RPCError:
            return None
        try:
            size = int(result.get("size") or 0)
            weight = int(result.get("weight") or 0)
        except (TypeError, ValueError):
            return None
        return max(size, weight) or None

    def estimate_fee(self, priority: int = 2) -> Optional[int]:
        size = self.estimate_tx_size()
        # Si el RPC no puede calcular el tamaño (wallet recién creada, sin
        # daemon, etc.), usamos un tamaño conservador típico de 1 entrada.
        if not size:
            size = 2000
        info = daemon_fee_estimate(self.settings)
        if not info:
            return None
        fees = info.get("fees") if isinstance(info.get("fees"), list) else []
        priority_index = {1: 0, 2: 1, 3: 2}.get(int(priority))
        per_byte = None
        if priority_index is not None and priority_index < len(fees):
            with contextlib.suppress(TypeError, ValueError):
                per_byte = int(fees[priority_index])
        if not per_byte:
            with contextlib.suppress(TypeError, ValueError):
                per_byte = int(info.get("fee") or 0)
        if not per_byte:
            return None
        with contextlib.suppress(TypeError, ValueError):
            mask = int(info.get("quantization_mask") or 1)
            return estimate_fee_atomic(size, per_byte, mask)
        return None

    def transfer(
        self,
        address: str,
        amount: int,
        priority: int = 2,
        payment_id: Optional[str] = None,
        do_not_relay: bool = False,
        get_tx_hex: bool = False,
        get_tx_metadata: bool = False,
        timeout: float = 300,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "destinations": [{"amount": int(amount), "address": address}],
            "account_index": 0,
            "priority": int(priority),
        }
        if payment_id:
            params["payment_id"] = payment_id
        if do_not_relay:
            params["do_not_relay"] = True
        if get_tx_hex:
            params["get_tx_hex"] = True
        if get_tx_metadata:
            params["get_tx_metadata"] = True
        return self.rpc(
            "transfer",
            params,
            timeout=timeout,
            retry=False,  # nunca reintentar un envío automáticamente
        )

    def describe_unsigned(
        self, unsigned_txset: str, timeout: float = 120
    ) -> dict[str, Any]:
        return self.rpc(
            "describe_transfer",
            {"unsigned_txset": unsigned_txset},
            timeout=timeout,
        )

    def sign_transfer(
        self, unsigned_txset: str, timeout: float = 600
    ) -> dict[str, Any]:
        return self.rpc(
            "sign_transfer",
            {"unsigned_txset": unsigned_txset},
            timeout=timeout,
            retry=False,
        )

    def submit_transfer(
        self, signed_txset: str, timeout: float = 600
    ) -> dict[str, Any]:
        return self.rpc(
            "submit_transfer",
            {"tx_data_hex": signed_txset},
            timeout=timeout,
            retry=False,
        )


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _split_host_port(address: str) -> tuple[str, int]:
    host, port = address.rsplit(":", 1)
    return host.strip("[]"), int(port)


def daemon_fee_estimate(settings: Settings) -> Optional[dict[str, Any]]:
    """Consulta get_fee_estimate al monerod configurado (solo HTTP)."""
    if settings.offline or not settings.daemon_address:
        return None
    if settings.daemon_ssl == "enabled" or settings.proxy or settings.daemon_login:
        # La consulta directa es HTTP plano; con TLS/proxy/auth la omitimos
        # en lugar de degradar la conexión.
        return None
    try:
        host, port = _split_host_port(settings.daemon_address)
        connection = http.client.HTTPConnection(host, port, timeout=5)
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "0",
                "method": "get_fee_estimate",
                "params": {"grace_blocks": 1},
            },
            separators=(",", ":"),
        )
        connection.request(
            "POST", "/json_rpc", body, {"Content-Type": "application/json"}
        )
        response = connection.getresponse()
        raw = response.read().decode("utf-8", "replace")
        connection.close()
        if response.status != 200:
            return None
        data = json.loads(raw)
        if data.get("error"):
            return None
        result = data.get("result")
        if isinstance(result, dict) and int(result.get("fee") or 0) > 0:
            return result
    except (OSError, ValueError, TypeError, http.client.HTTPException):
        return None
    return None


def estimate_fee_atomic(
    size_bytes: int, fee_per_byte: int, quantization_mask: int = 1
) -> Optional[int]:
    if size_bytes <= 0 or fee_per_byte <= 0:
        return None
    atomic = int(size_bytes) * int(fee_per_byte)
    mask = int(quantization_mask or 1)
    if mask > 1:
        atomic = ((atomic + mask - 1) // mask) * mask
    return atomic if atomic > 0 else None


# ---------------------------------------------------------------------------
# Flujos de wallet
# ---------------------------------------------------------------------------


def prompt_new_password(settings: Settings, ui: UI) -> str:
    while True:
        first = ui.secret("Contraseña nueva de la wallet: ")
        if len(first) < MIN_PASSWORD_LENGTH and not settings.allow_weak_password:
            ui.error(
                f"Usa al menos {MIN_PASSWORD_LENGTH} caracteres "
                "(o pasa --allow-weak-password, no recomendado)."
            )
            continue
        if not first:
            ui.error("La contraseña no puede estar vacía.")
            continue
        second = ui.secret("Repite la contraseña: ")
        if first != second:
            ui.error("Las contraseñas no coinciden.")
            continue
        if len(first) < MIN_PASSWORD_LENGTH:
            ui.warn("Contraseña débil aceptada por --allow-weak-password.")
        return first


def show_seed_and_confirm(ui: UI, seed: str) -> bool:
    words = seed.split()
    if len(words) < 12:
        raise BunkerError("La semilla recibida no parece una semilla Monero válida")
    ui.clear()
    ui.banner()
    ui.title("SEMILLA DE RECUPERACIÓN (NO LA COMPARTAS)")
    ui.warn("Estas 25 palabras son la wallet. Quien las tenga puede gastar todo.")
    ui.warn("Escríbelas en papel o metal. No las guardes en fotos, nube ni email.")
    print()
    for start in range(0, len(words), 5):
        row = words[start : start + 5]
        print(
            "   "
            + "  ".join(
                f"{start + index + 1:2d}. {word:<12}"
                for index, word in enumerate(row)
            )
        )
    print()
    ui.warn("No envíes fondos hasta haber confirmado y guardado la semilla.")
    print()
    try:
        copied = ui.ask(
            "¿Ya copiaste la semilla? La pantalla se limpiará para el quiz (s/N): "
        ).strip().lower()
        if copied not in ("s", "si", "sí", "y", "yes"):
            ui.warn(
                "No se limpió la pantalla. La wallet ya existe, pero su semilla no "
                "está confirmada. NO envíes fondos todavía."
            )
            return False
        word_indices = sorted(
            secrets.SystemRandom().sample(range(len(words)), min(3, len(words)))
        )
        ui.clear()
        ui.banner()
        ui.title("CONFIRMACIÓN DE SEMILLA")
        ui.info("La semilla ya no está en pantalla. Escribe las palabras pedidas.")
        ui.warn("La entrada no se muestra. Si no las recuerdas, cancela y NO envíes fondos.")
        print()
        for index in word_indices:
            for attempt in range(3):
                answer = ui.secret(f"Palabra #{index + 1}: ").strip().lower()
                if answer == words[index].lower():
                    break
                if attempt < 2:
                    ui.error("No coincide. Vuelve a intentar.")
            else:
                ui.error("No se pudo confirmar la semilla.")
                ui.warn(
                    "La wallet ya existe. NO envíes fondos hasta recuperar la semilla "
                    "con: monero-wallet-cli --wallet-file <ruta> seed"
                )
                return False
    except (KeyboardInterrupt, EOFError, UserCancelled):
        ui.warn(
            "Confirmación cancelada. La wallet ya existe; NO envíes fondos hasta "
            "verificar que guardaste la semilla."
        )
        return False
    ui.clear()
    ui.ok("Semilla confirmada. Haz además una restauración de prueba antes de usarla.")
    return True


def create_wallet_flow(settings: Settings, ui: UI) -> Optional[Wallet]:
    ui.clear()
    ui.banner()
    ui.title("CREAR NUEVA WALLET")
    ui.info("La wallet se creará dentro de: " + str(settings.data_dir))
    print()
    name = ui.ask("Nombre (ej. wallet_ahorro): ")
    try:
        name = validate_wallet_name(name)
    except BunkerError as exc:
        ui.error(str(exc))
        ui.pause()
        return None
    directory, _, keys_file = wallet_paths(settings.data_dir, name)
    if directory.exists():
        ui.error(f"Ya existe una carpeta llamada {name!r}.")
        ui.pause()
        return None

    password = prompt_new_password(settings, ui)
    try:
        directory.mkdir(mode=0o700)
    except OSError as exc:
        ui.error(f"No se pudo crear {directory}: {exc}")
        ui.pause()
        return None
    with contextlib.suppress(OSError):
        os.chmod(directory, 0o700)

    rpc = MoneroRPC(settings, directory, name)
    seed = ""
    address = ""
    try:
        with spinner("Iniciando motor Monero (RPC local)..."):
            rpc.start()
        with spinner("Generando wallet y cifrando claves..."):
            rpc.create_wallet(name, password)
        with spinner("Obteniendo semilla y dirección..."):
            seed = rpc.query_seed()
            address = rpc.get_address()
        with contextlib.suppress(OSError):
            write_meta(directory, name, settings.network)
        with spinner("Cerrando wallet..."):
            rpc.close()
    except BaseException as exc:
        rpc.close()
        if not keys_file.exists():
            shutil.rmtree(directory, ignore_errors=True)
        else:
            ui.error(
                "La wallet se creó pero ocurrió un error. NO envíes fondos todavía. "
                "Revisa la carpeta y recupera la semilla con monero-wallet-cli."
            )
        if isinstance(exc, BunkerError):
            ui.error(str(exc))
        else:
            ui.error(f"Error inesperado: {exc}")
        ui.pause()
        return None
    finally:
        del password

    confirmed = show_seed_and_confirm(ui, seed)
    if not confirmed:
        ui.pause()
        return None
    with contextlib.suppress(OSError):
        update_meta(directory, seed_confirmed=True)
    ui.info("Dirección de la nueva wallet:")
    print(f"    {address}")
    ui.pause()
    return load_wallet(settings.data_dir, name)


def restore_wallet_flow(settings: Settings, ui: UI) -> Optional[Wallet]:
    ui.clear()
    ui.banner()
    ui.title("RESTAURAR WALLET DESDE SEMILLA")
    ui.warn(
        "La semilla es la wallet. Escríbela sin cámaras ni screen sharing; la "
        "entrada no se mostrará en pantalla."
    )
    print()
    name = ui.ask("Nombre para la wallet restaurada (ej. wallet_recuperada): ")
    try:
        name = validate_wallet_name(name)
    except BunkerError as exc:
        ui.error(str(exc))
        ui.pause()
        return None
    directory, _, keys_file = wallet_paths(settings.data_dir, name)
    if directory.exists():
        ui.error(f"Ya existe una carpeta llamada {name!r}.")
        ui.pause()
        return None
    password = prompt_new_password(settings, ui)
    seed = ""
    try:
        seed = ui.secret("Semilla (25 o 13 palabras): ").strip().lower()
        words = seed.split()
        if len(words) not in (13, 25):
            ui.error(
                "La semilla debe tener 25 palabras (o 13 para seeds cortas). "
                "Sepáralas con espacios."
            )
            ui.pause()
            return None
        language = ui.ask("Idioma de la semilla [English]: ") or "English"
        height_text = ui.ask(
            "Altura de restauración (0 = escanear desde el génesis): "
        ) or "0"
        try:
            restore_height = int(height_text)
        except ValueError:
            ui.error("La altura debe ser un número entero.")
            ui.pause()
            return None
        if restore_height < 0:
            ui.error("La altura no puede ser negativa.")
            ui.pause()
            return None
        try:
            directory.mkdir(mode=0o700)
        except OSError as exc:
            ui.error(f"No se pudo crear {directory}: {exc}")
            ui.pause()
            return None
        with contextlib.suppress(OSError):
            os.chmod(directory, 0o700)

        rpc: Optional[MoneroRPC] = None
        address = ""
        try:
            rpc = MoneroRPC(settings, directory, name)
            with spinner("Iniciando motor Monero (RPC local)..."):
                rpc.start()
            with spinner("Restaurando wallet y validando semilla..."):
                result = rpc.restore_wallet(
                    name,
                    password,
                    seed,
                    restore_height=restore_height,
                    language=language,
                )
                address = str(result.get("address") or "").strip()
                if not address:
                    raise BunkerError(
                        "El RPC no devolvió una dirección al restaurar la wallet"
                    )
            with contextlib.suppress(OSError):
                write_meta(directory, name, settings.network, seed_confirmed=True)
            with spinner("Cerrando wallet..."):
                rpc.close()
        except BaseException as exc:
            if rpc is not None:
                with contextlib.suppress(Exception):
                    rpc.close()
            if not keys_file.exists():
                shutil.rmtree(directory, ignore_errors=True)
            else:
                ui.warn(
                    "La wallet restaurada existe, pero ocurrió un error. Revisa la "
                    "carpeta antes de usarla."
                )
            if isinstance(exc, BunkerError):
                ui.error(str(exc))
            else:
                ui.error(f"Error inesperado: {exc}")
            ui.pause()
            return None
        finally:
            del seed
            del password
        ui.ok("Wallet restaurada.")
        ui.info("Dirección restaurada:")
        print(f"    {address}")
        ui.warn(
            "Verifica que la altura de restauración sea anterior al primer uso; "
            "si el saldo no aparece, restaura con una altura menor y vuelve a sincronizar."
        )
        ui.pause()
        return load_wallet(settings.data_dir, name)
    except (KeyboardInterrupt, UserCancelled):
        with contextlib.suppress(Exception):
            del seed
            del password
        raise


def create_watch_only_flow(settings: Settings, ui: UI) -> Optional[Wallet]:
    ui.clear()
    ui.banner()
    ui.title("CREAR WALLET WATCH-ONLY (SOLO VER)")
    ui.warn(
        "Una wallet watch-only tiene la clave de vista, no la de gasto. Puede "
        "consultar saldo e historial y preparar transacciones sin firmar."
    )
    ui.warn(
        "La clave de vista permite ver todo el historial de la wallet. Trátala "
        "como un secreto: no la publiques."
    )
    print()
    name = ui.ask("Nombre de la wallet watch-only (ej. wallet_online): ")
    try:
        name = validate_wallet_name(name)
    except BunkerError as exc:
        ui.error(str(exc))
        ui.pause()
        return None
    directory, _, keys_file = wallet_paths(settings.data_dir, name)
    if directory.exists():
        ui.error(f"Ya existe una carpeta llamada {name!r}.")
        ui.pause()
        return None
    password = prompt_new_password(settings, ui)
    address = ""
    view_key = ""
    try:
        try:
            address = normalize_address(ui.ask("Dirección pública (95 caracteres): "))
        except BunkerError as exc:
            ui.error(str(exc))
            ui.pause()
            return None
        view_key = ui.secret("Clave de vista privada (64 hex): ").strip().lower()
        if not VIEW_KEY_RE.fullmatch(view_key):
            ui.error("La clave de vista debe ser hexadecimal de 64 caracteres.")
            ui.pause()
            return None
        height_text = ui.ask(
            "Altura de restauración (0 = escanear desde el génesis): "
        ) or "0"
        try:
            restore_height = int(height_text)
        except ValueError:
            ui.error("La altura debe ser un número entero.")
            ui.pause()
            return None
        if restore_height < 0:
            ui.error("La altura no puede ser negativa.")
            ui.pause()
            return None
        language = ui.ask("Idioma [English]: ") or "English"
        try:
            directory.mkdir(mode=0o700)
        except OSError as exc:
            ui.error(f"No se pudo crear {directory}: {exc}")
            ui.pause()
            return None
        with contextlib.suppress(OSError):
            os.chmod(directory, 0o700)

        rpc: Optional[MoneroRPC] = None
        try:
            rpc = MoneroRPC(settings, directory, name)
            with spinner("Iniciando motor Monero (RPC local)..."):
                rpc.start()
            with spinner("Generando wallet watch-only..."):
                result = rpc.generate_from_keys(
                    name,
                    password,
                    address,
                    view_key,
                    restore_height=restore_height,
                    language=language,
                )
                returned = str(result.get("address") or "").strip()
                if returned and returned != address:
                    raise BunkerError(
                        "La dirección devuelta no coincide con la dirección indicada"
                    )
            with contextlib.suppress(OSError):
                write_meta(
                    directory,
                    name,
                    settings.network,
                    seed_confirmed=True,
                    watch_only=True,
                )
            with spinner("Cerrando wallet..."):
                rpc.close()
        except BaseException as exc:
            if rpc is not None:
                with contextlib.suppress(Exception):
                    rpc.close()
            if not keys_file.exists():
                shutil.rmtree(directory, ignore_errors=True)
            else:
                ui.warn("La wallet watch-only existe, pero ocurrió un error.")
            if isinstance(exc, BunkerError):
                ui.error(str(exc))
            else:
                ui.error(f"Error inesperado: {exc}")
            ui.pause()
            return None
        finally:
            del password
            del view_key
        ui.ok("Wallet watch-only creada.")
        ui.info("Dirección:")
        print(f"    {address}")
        ui.warn(
            "Para enviar, prepara la transacción aquí, fírmala en la máquina "
            "offline y transmite el archivo firmado desde esta wallet."
        )
        ui.pause()
        return load_wallet(settings.data_dir, name)
    except (KeyboardInterrupt, UserCancelled):
        with contextlib.suppress(Exception):
            del password
            del view_key
        raise


def authenticate_wallet(
    settings: Settings, ui: UI, wallet: Wallet
) -> Optional[MoneroRPC]:
    meta_network = str(wallet.meta.get("network") or "").strip().lower()
    if meta_network and meta_network != settings.network:
        ui.error(
            f"La wallet se creó para {meta_network}, pero la configuración actual "
            f"es {settings.network}. Cambia --network o usa el data-dir correcto."
        )
        ui.pause()
        return None

    rpc = MoneroRPC(settings, wallet.directory, wallet.name)
    try:
        with spinner("Iniciando motor Monero (RPC local)..."):
            rpc.start()
        for attempt in range(1, 4):
            password = ui.secret(
                f"Contraseña de {wallet.name} (intento {attempt}/3): "
            )
            try:
                if not password:
                    ui.error("La contraseña no puede estar vacía.")
                    continue
                with spinner("Descifrando wallet..."):
                    rpc.open_wallet(wallet.name, password)
                return rpc
            except RPCError as exc:
                message = str(exc).lower()
                if "failed to open wallet" in message or "invalid password" in message:
                    ui.error("Contraseña incorrecta.")
                    continue
                raise
            finally:
                del password
        ui.error("Demasiados intentos fallidos.")
        rpc.close()
        return None
    except BaseException:
        rpc.close()
        raise


def refresh_session(
    settings: Settings, ui: UI, rpc: MoneroRPC, show_message: bool = True
) -> Optional[tuple[dict[str, Any], int, bool]]:
    """Devuelve (balance, altura, fresh). fresh=False significa caché local."""
    if settings.offline:
        if show_message:
            ui.warn("Modo offline: no se consulta el nodo; el saldo es la caché local.")
        try:
            return rpc.get_balance(), rpc.get_height(), False
        except BunkerError as exc:
            ui.error(str(exc))
            return None
    try:
        with spinner("Sincronizando con el nodo..."):
            result = rpc.refresh()
        balance = rpc.get_balance()
        height = rpc.get_height()
        if show_message:
            fetched = int(result.get("blocks_fetched", 0) or 0)
            if fetched:
                ui.ok(f"Sincronizado: {fetched} bloque(s) nuevo(s).")
            else:
                ui.ok("Sincronizado: sin bloques nuevos.")
        return balance, height, True
    except BunkerError as exc:
        ui.warn(f"No se pudo sincronizar: {exc}")
        try:
            return rpc.get_balance(), rpc.get_height(), False
        except BunkerError:
            return None


def render_wallet(
    ui: UI,
    settings: Settings,
    wallet: Wallet,
    address: str,
    balance: dict[str, Any],
    height: int,
    refreshed_at: Optional[str],
) -> None:
    ui.clear()
    ui.banner()
    print()
    print(f"  Wallet     : {ui.bold(wallet.name)}")
    if wallet_is_watch_only(wallet):
        print(f"  Modo       : {ui.cyan('watch-only (sin clave de gasto)')}")
    print(f"  Red        : {settings.network}")
    if settings.offline:
        print(f"  Nodo       : {ui.yellow('OFFLINE (sin conexión)')}")
    else:
        print(f"  Nodo       : {settings.daemon_address}")
    print(f"  Dirección  : {shorten(address)}")
    print()
    print(f"  Saldo      : {ui.bold(format_xmr(int(balance.get('balance', 0))) + ' XMR')}")
    print(
        "  Disponible : "
        + ui.green(format_xmr(int(balance.get("unlocked_balance", 0))) + " XMR")
    )
    print(f"  Altura     : {height}")
    print(f"  Actualizado: {refreshed_at or 'caché local'}")
    if wallet.meta.get("seed_confirmed") is False:
        print()
        print(
            ui.yellow(
                "  [!] Semilla NO confirmada: el envío está bloqueado hasta verificarla."
            )
        )
    print()
    print(ui.cyan("-" * 64))
    print("  1) Recibir (dirección + QR)")
    if wallet_is_watch_only(wallet):
        print("  2) Preparar envío (sin firmar)")
    elif settings.offline:
        print("  2) Enviar XMR (bloqueado en modo offline)")
    else:
        print("  2) Enviar XMR")
    print("  3) Actualizar saldo")
    print("  4) Historial de transacciones")
    if wallet_is_watch_only(wallet):
        print("  u) Enviar transacción firmada")
    else:
        print("  f) Firmar transacción desde archivo")
        print("  u) Enviar transacción firmada")
    print("  5) Cerrar wallet y volver")
    print(ui.cyan("-" * 64))
    if settings.idle_timeout > 0:
        print(
            ui.yellow(
                f"  Bloqueo automático tras {settings.idle_timeout}s sin actividad."
            )
        )
    print(ui.yellow("  La wallet permanece descifrada en memoria hasta cerrar sesión."))


def show_receive(ui: UI, settings: Settings, address: str) -> None:
    ui.clear()
    ui.banner()
    ui.title("RECIBIR XMR")
    ui.info("Dirección pública (primary):")
    print()
    print(f"    {address}")
    print()
    uri = f"monero:{address}"
    ui.info(f"URI: {uri}")
    print()
    if not settings.qrencode_path:
        ui.warn("qrencode no disponible; instala qrencode para ver el QR.")
        return
    columns = shutil.get_terminal_size((80, 24)).columns
    # qrencode usa 2 celdas por módulo para que el QR sea cuadrado en la
    # terminal. Un monedero de 95 caracteres ocupa ~117 columnas.
    if columns < 118:
        ui.warn(
            "Terminal demasiado estrecha para el QR (necesita ~118 columnas). "
            "Amplía la ventana o usa otra terminal; la dirección de arriba es válida."
        )
        return
    command = build_qr_command(settings.qrencode_path, uri, "ANSIUTF8")
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        ui.warn(f"No se pudo ejecutar qrencode: {exc}")
        return
    if result.returncode != 0 or not result.stdout.strip():
        ui.warn("qrencode no pudo generar el QR.")
        return
    print(result.stdout)
    ui.info("Escanea el QR con la app de Monero o copia la dirección.")


def summarize_unsigned_description(result: dict[str, Any]) -> dict[str, Any]:
    recipients: list[dict[str, Any]] = []
    fee = 0
    change = 0
    payment_ids: set[str] = set()
    entries = result.get("desc")
    if not isinstance(entries, list):
        entries = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        with contextlib.suppress(TypeError, ValueError):
            fee += int(entry.get("fee") or 0)
        with contextlib.suppress(TypeError, ValueError):
            change += int(entry.get("change_amount") or 0)
        payment_id = str(entry.get("payment_id") or "").strip()
        if payment_id:
            payment_ids.add(payment_id)
        items = entry.get("recipients")
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                with contextlib.suppress(TypeError, ValueError):
                    recipients.append(
                        {
                            "address": str(item.get("address") or ""),
                            "amount": int(item.get("amount") or 0),
                        }
                    )
    return {
        "recipients": recipients,
        "fee": fee,
        "change": change,
        "payment_ids": sorted(payment_ids),
    }


def history_entries(
    result: dict[str, Any], chain_height: int = 0
) -> list[dict[str, Any]]:
    labels = [
        ("in", "IN"),
        ("out", "OUT"),
        ("pending", "PEND"),
        ("pool", "POOL"),
        ("failed", "FAIL"),
    ]
    entries: list[dict[str, Any]] = []
    for key, label in labels:
        items = result.get(key)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            try:
                height = int(item.get("height") or 0)
            except (TypeError, ValueError):
                height = 0
            try:
                timestamp = int(item.get("timestamp") or 0)
            except (TypeError, ValueError):
                timestamp = 0
            confirmations = item.get("confirmations")
            if confirmations is None and height > 0 and chain_height >= height:
                confirmations = chain_height - height + 1
            try:
                confirmations = int(confirmations or 0)
            except (TypeError, ValueError):
                confirmations = 0
            destinations = item.get("destinations")
            dest = ""
            if isinstance(destinations, list) and destinations:
                first = destinations[0]
                if isinstance(first, dict):
                    dest = str(first.get("address") or "")
            entries.append(
                {
                    "type": label,
                    "amount": item.get("amount", 0),
                    "fee": item.get("fee", 0),
                    "height": height,
                    "confirmations": confirmations,
                    "timestamp": timestamp,
                    "txid": str(item.get("txid") or ""),
                    "destination": dest,
                    "payment_id": str(item.get("payment_id") or ""),
                }
            )
    entries.sort(key=lambda entry: (entry["timestamp"], entry["height"]), reverse=True)
    return entries


def show_history(ui: UI, rpc: MoneroRPC, chain_height: int) -> None:
    ui.clear()
    ui.banner()
    ui.title("HISTORIAL DE TRANSACCIONES")
    try:
        with spinner("Consultando transferencias..."):
            result = rpc.get_transfers()
    except BunkerError as exc:
        ui.error(f"No se pudo obtener el historial: {exc}")
        ui.warn(
            "En modo offline el historial puede no estar disponible; el saldo "
            "en caché sí se conserva."
        )
        ui.pause()
        return
    entries = history_entries(result, chain_height)
    if not entries:
        ui.info("No hay transferencias en la caché de esta wallet.")
        ui.pause()
        return
    print(
        f"  {'Tipo':<5} {'Monto':>16} {'Fee':>12} {'Conf':>5} {'Altura':>9}  "
        "Fecha        TXID"
    )
    print("  " + "-" * 92)
    for entry in entries[:25]:
        amount = format_xmr(int(entry["amount"] or 0))
        fee = format_xmr(int(entry["fee"] or 0)) if entry["type"] == "OUT" else "-"
        if entry["timestamp"]:
            date = _dt.datetime.fromtimestamp(entry["timestamp"]).strftime(
                "%Y-%m-%d %H:%M"
            )
        else:
            date = "-"
        txid = shorten(entry["txid"], 10, 8) if entry["txid"] else "-"
        line = (
            f"  {entry['type']:<5} {amount:>16} {fee:>12} "
            f"{entry['confirmations']:>5} {entry['height']:>9}  {date:<16} {txid}"
        )
        print(line)
        if entry["destination"]:
            print(f"        -> {shorten(entry['destination'], 20, 12)}")
    if len(entries) > 25:
        ui.info(f"Mostrando 25 de {len(entries)} transferencias.")
    print()
    ui.warn(
        "Conf/Altura 0 y tipo POOL/PEND significan que la transacción aún no está "
        "minada. Verifica antes de reintentar un envío."
    )
    ui.pause()


def choose_priority(ui: UI) -> int:
    print()
    print("  Prioridad de la transacción:")
    print("    1) Baja   (más barata, puede tardar más)")
    print("    2) Normal (recomendada)")
    print("    3) Alta   (más rápida, comisión mayor)")
    while True:
        choice = ui.ask("  Opción [2]: ") or "2"
        if choice in ("1", "2", "3"):
            return int(choice)
        ui.error("Elige 1, 2 o 3.")


def show_send(
    ui: UI,
    settings: Settings,
    rpc: MoneroRPC,
    wallet: Wallet,
    balance: dict[str, Any],
) -> bool:
    """Muestra el flujo de envío. Devuelve True si se emitió una transacción."""
    if settings.offline:
        ui.error("Modo offline: el envío está bloqueado. Reinicia sin --offline.")
        ui.pause()
        return False
    if wallet.meta.get("seed_confirmed") is False:
        ui.error(
            "Esta wallet no tiene la semilla confirmada. No se permite enviar hasta "
            "verificarla y restaurarla en una wallet de prueba."
        )
        ui.pause()
        return False
    ui.clear()
    ui.banner()
    ui.title("ENVIAR XMR")
    raw_address = ui.ask("Dirección destino: ")
    try:
        address, uri_amount, payment_id = parse_monero_uri(raw_address)
    except BunkerError as exc:
        ui.error(str(exc))
        ui.pause()
        return False
    try:
        validation = rpc.validate_address(address)
    except BunkerError as exc:
        ui.warn(f"No se pudo validar la dirección contra el RPC: {exc}")
        validation = {}
    if validation:
        if not validation.get("valid"):
            ui.error("El RPC considera que la dirección no es válida.")
            ui.pause()
            return False
        nettype = str(validation.get("nettype") or "").lower()
        if nettype and nettype != settings.network:
            ui.error(
                f"La dirección es de {nettype}, pero estás en {settings.network}."
            )
            ui.pause()
            return False
    if uri_amount is not None:
        default_amount = format_xmr(uri_amount)
        raw_amount = ui.ask(f"Monto a enviar (XMR) [{default_amount}]: ")
        if not raw_amount.strip():
            amount = uri_amount
        else:
            try:
                amount = parse_xmr_amount(raw_amount)
            except BunkerError as exc:
                ui.error(str(exc))
                ui.pause()
                return False
    else:
        raw_amount = ui.ask("Monto a enviar (XMR): ")
        try:
            amount = parse_xmr_amount(raw_amount)
        except BunkerError as exc:
            ui.error(str(exc))
            ui.pause()
            return False
    priority = choose_priority(ui)
    with spinner("Estimando comisión..."):
        fee_estimate = rpc.estimate_fee(priority)

    unlocked = int(balance.get("unlocked_balance", 0) or 0)
    total = int(balance.get("balance", 0) or 0)
    ui.clear()
    ui.banner()
    ui.title("CONFIRMAR ENVÍO")
    print(f"  Destino   : {address}")
    if payment_id:
        print(f"  Payment ID: {payment_id}")
    print(f"  Monto     : {ui.bold(format_xmr(amount) + ' XMR')}")
    print(f"  Prioridad : {priority} (1=baja, 2=normal, 3=alta)")
    print(f"  Saldo     : {format_xmr(total)} XMR")
    print(f"  Disponible: {format_xmr(unlocked)} XMR")
    if fee_estimate is not None:
        print(f"  Comisión  : ≈ {format_xmr(fee_estimate)} XMR (estimada)")
        print(f"  Total est.: ≈ {format_xmr(amount + fee_estimate)} XMR")
    else:
        print("  Comisión  : se calculará al firmar (estimación no disponible)")
    print()
    ui.warn("La comisión de red se descuenta aparte. La operación es IRREVERSIBLE.")
    if fee_estimate is not None and amount + fee_estimate > unlocked:
        ui.warn(
            "El monto más la comisión estimada supera el saldo disponible; "
            "el nodo podría rechazar la transacción."
        )
    if amount > unlocked:
        print()
        ui.error(
            "El monto supera el saldo disponible (incluye fondos pendientes de "
            "confirmar). Espera a que se desbloqueen o reduce el monto."
        )
        ui.pause()
        return False
    if ui.ask('Escribe exactamente "ENVIAR" para confirmar: ').strip() != "ENVIAR":
        ui.error("Envío cancelado.")
        ui.pause()
        return False

    try:
        with spinner("Firmando y transmitiendo la transacción..."):
            result = rpc.transfer(address, amount, priority, payment_id=payment_id)
    except RPCError as exc:
        ui.error(f"El nodo rechazó la transacción: {exc}")
        ui.pause()
        return False
    except (KeyboardInterrupt, SystemExit):
        ui.error(
            "Interrumpido durante la firma/transmisión. La transacción pudo haberse "
            "firmado o emitido: NO reintentes a ciegas; verifica el txpool/historial."
        )
        raise
    except BunkerError as exc:
        ui.error(str(exc))
        ui.warn(
            "No reintentes a ciegas: si fue un timeout, la transacción pudo haberse "
            "firmado o transmitido. Usa la opción 4 (Historial) para verificar "
            "pool/pendientes antes de repetir."
        )
        ui.pause()
        return False

    txid = str(result.get("tx_hash") or "").strip()
    fee = result.get("fee")
    ui.clear()
    ui.banner()
    ui.title("TRANSACCIÓN ENVIADA")
    if txid:
        ui.ok("Transacción transmitida.")
        print(f"  TXID: {txid}")
    else:
        ui.warn("El RPC no devolvió TXID; revisa el estado en la wallet.")
    if fee is not None:
        with contextlib.suppress(TypeError, ValueError):
            print(f"  Comisión: {format_xmr(int(fee))} XMR")
    print()
    ui.warn("El saldo puede tardar en reflejarse hasta que la transacción se mine.")
    ui.pause()
    return True


def show_prepare_unsigned(
    ui: UI,
    settings: Settings,
    rpc: MoneroRPC,
    wallet: Wallet,
    balance: dict[str, Any],
) -> bool:
    if settings.offline:
        ui.error(
            "Modo offline: no se puede construir la transacción sin un nodo "
            "(se necesitan decoys y altura)."
        )
        ui.pause()
        return False
    if not wallet_is_watch_only(wallet):
        ui.error(
            "Esta wallet tiene clave de gasto. Para el flujo offline, usa una "
            "wallet watch-only en la máquina online."
        )
        ui.pause()
        return False
    ui.clear()
    ui.banner()
    ui.title("PREPARAR TRANSACCIÓN SIN FIRMAR")
    raw_address = ui.ask("Dirección destino: ")
    try:
        address, uri_amount, payment_id = parse_monero_uri(raw_address)
    except BunkerError as exc:
        ui.error(str(exc))
        ui.pause()
        return False
    try:
        validation = rpc.validate_address(address)
    except BunkerError as exc:
        ui.warn(f"No se pudo validar la dirección contra el RPC: {exc}")
        validation = {}
    if validation:
        if not validation.get("valid"):
            ui.error("El RPC considera que la dirección no es válida.")
            ui.pause()
            return False
        nettype = str(validation.get("nettype") or "").lower()
        if nettype and nettype != settings.network:
            ui.error(f"La dirección es de {nettype}, pero estás en {settings.network}.")
            ui.pause()
            return False
    if uri_amount is not None:
        default_amount = format_xmr(uri_amount)
        raw_amount = ui.ask(f"Monto a enviar (XMR) [{default_amount}]: ")
        if not raw_amount.strip():
            amount = uri_amount
        else:
            try:
                amount = parse_xmr_amount(raw_amount)
            except BunkerError as exc:
                ui.error(str(exc))
                ui.pause()
                return False
    else:
        try:
            amount = parse_xmr_amount(ui.ask("Monto a enviar (XMR): "))
        except BunkerError as exc:
            ui.error(str(exc))
            ui.pause()
            return False
    priority = choose_priority(ui)
    with spinner("Estimando comisión..."):
        fee_estimate = rpc.estimate_fee(priority)
    unlocked = int(balance.get("unlocked_balance", 0) or 0)
    ui.clear()
    ui.banner()
    ui.title("CONFIRMAR TRANSACCIÓN SIN FIRMAR")
    print(f"  Destino   : {address}")
    if payment_id:
        print(f"  Payment ID: {payment_id}")
    print(f"  Monto     : {ui.bold(format_xmr(amount) + ' XMR')}")
    print(f"  Prioridad : {priority} (1=baja, 2=normal, 3=alta)")
    print(f"  Disponible: {format_xmr(unlocked)} XMR")
    if fee_estimate is not None:
        print(f"  Comisión  : ≈ {format_xmr(fee_estimate)} XMR (estimada)")
    else:
        print("  Comisión  : se calculará al firmar")
    print()
    ui.warn("Esto NO transmite nada: genera un archivo para firmar offline.")
    if amount > unlocked:
        ui.error("El monto supera el saldo disponible de la wallet watch-only.")
        ui.pause()
        return False
    if ui.ask('Escribe exactamente "PREPARAR" para continuar: ').strip() != "PREPARAR":
        ui.error("Preparación cancelada.")
        ui.pause()
        return False
    try:
        with spinner("Construyendo transacción sin firmar..."):
            result = rpc.transfer(
                address,
                amount,
                priority,
                payment_id=payment_id,
                do_not_relay=True,
                get_tx_hex=True,
            )
    except RPCError as exc:
        ui.error(f"El nodo rechazó la transacción: {exc}")
        ui.pause()
        return False
    except BunkerError as exc:
        ui.error(str(exc))
        ui.warn(
            "No se transmitió nada. Si el error fue de red, verifica el estado "
            "de la wallet antes de reintentar."
        )
        ui.pause()
        return False
    unsigned_txset = str(result.get("unsigned_txset") or "").strip()
    if not unsigned_txset:
        ui.error(
            "El RPC no devolvió unsigned_txset. Comprueba que la wallet es "
            "watch-only y que el nodo está sincronizado."
        )
        ui.pause()
        return False
    try:
        description = rpc.describe_unsigned(unsigned_txset)
    except BunkerError as exc:
        ui.error(f"No se pudo verificar la transacción construida: {exc}")
        ui.pause()
        return False
    summary = summarize_unsigned_description(description)
    recipients = summary["recipients"]
    total_out = sum(int(item["amount"]) for item in recipients)
    if (
        len(recipients) != 1
        or recipients[0]["address"] != address
        or total_out != amount
    ):
        ui.error(
            "La transacción construida no coincide con el destino/monto solicitado. "
            "No se guardó el archivo."
        )
        ui.pause()
        return False
    payload = {
        "kind": UNSIGNED_TX_KIND,
        "version": 1,
        "network": settings.network,
        "wallet": wallet.name,
        "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "unsigned_txset": unsigned_txset,
        "tx_hash": str(result.get("tx_hash") or ""),
        "amount": amount,
        "fee": result.get("fee"),
        "destination": address,
        "payment_id": payment_id or "",
    }
    try:
        path = write_tx_payload(settings, "unsigned", wallet, payload)
    except OSError as exc:
        ui.error(f"No se pudo guardar el archivo: {exc}")
        ui.pause()
        return False
    ui.clear()
    ui.banner()
    ui.title("TRANSACCIÓN SIN FIRMAR GUARDADA")
    ui.ok("Archivo creado para la máquina offline:")
    print(f"    {path}")
    print()
    ui.warn(
        "Llévalo por un medio controlado (USB), fírmalo en la máquina air-gapped "
        "y trae de vuelta el archivo firmado. No lo envíes por chat/email."
    )
    ui.pause()
    return True


def sign_transaction_file(
    ui: UI, settings: Settings, rpc: MoneroRPC, wallet: Wallet
) -> bool:
    if wallet_is_watch_only(wallet):
        ui.error("Una wallet watch-only no tiene clave de gasto y no puede firmar.")
        ui.pause()
        return False
    ui.clear()
    ui.banner()
    ui.title("FIRMAR TRANSACCIÓN DESDE ARCHIVO")
    path_text = ui.ask("Archivo unsigned (ruta o nombre en outbox): ")
    try:
        path = resolve_tx_path(settings, path_text)
        payload = read_tx_payload(path)
        if payload.get("kind") != UNSIGNED_TX_KIND:
            raise BunkerError("El archivo no es una transacción sin firmar de este proyecto")
        unsigned_txset = str(payload.get("unsigned_txset") or "").strip()
        if not unsigned_txset:
            raise BunkerError("El archivo no contiene unsigned_txset")
        if payload.get("network") not in (None, settings.network):
            raise BunkerError(
                f"La transacción es de {payload.get('network')}, no de {settings.network}"
            )
    except BunkerError as exc:
        ui.error(str(exc))
        ui.pause()
        return False
    try:
        with spinner("Verificando transacción sin firmar..."):
            description = rpc.describe_unsigned(unsigned_txset)
    except BunkerError as exc:
        ui.error(f"No se pudo verificar la transacción: {exc}")
        ui.warn("No se firmará un archivo que no se pueda describir.")
        ui.pause()
        return False
    summary = summarize_unsigned_description(description)
    recipients = summary["recipients"]
    if not recipients:
        ui.error("La transacción no tiene destinatarios verificables; no se firma.")
        ui.pause()
        return False
    ui.clear()
    ui.banner()
    ui.title("VERIFICAR ANTES DE FIRMAR")
    for recipient in recipients:
        print(f"  Destino   : {recipient['address']}")
        print(f"  Monto     : {ui.bold(format_xmr(recipient['amount']) + ' XMR')}")
    print(f"  Fee       : {format_xmr(summary['fee'])} XMR")
    print(f"  Cambio    : {format_xmr(summary['change'])} XMR")
    if summary["payment_ids"]:
        print(f"  Payment ID: {', '.join(summary['payment_ids'])}")
    print()
    ui.warn("Verifica esta información contra lo que esperabas ANTES de firmar.")
    if ui.ask('Escribe exactamente "FIRMAR" para firmar: ').strip() != "FIRMAR":
        ui.error("Firma cancelada.")
        ui.pause()
        return False
    try:
        with spinner("Firmando transacción offline..."):
            result = rpc.sign_transfer(unsigned_txset)
    except RPCError as exc:
        ui.error(f"Error al firmar: {exc}")
        ui.pause()
        return False
    except BunkerError as exc:
        ui.error(str(exc))
        ui.pause()
        return False
    signed_txset = str(result.get("signed_txset") or "").strip()
    if not signed_txset:
        ui.error("El RPC no devolvió signed_txset")
        ui.pause()
        return False
    signed_payload = {
        "kind": SIGNED_TX_KIND,
        "version": 1,
        "network": settings.network,
        "wallet": wallet.name,
        "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "signed_txset": signed_txset,
        "tx_hash_list": result.get("tx_hash_list") or [],
        "amount": payload.get("amount"),
        "fee": payload.get("fee"),
        "destination": payload.get("destination"),
        "payment_id": payload.get("payment_id", ""),
        "source_file": str(path),
    }
    try:
        output = write_tx_payload(settings, "signed", wallet, signed_payload)
    except OSError as exc:
        ui.error(f"No se pudo guardar el archivo firmado: {exc}")
        ui.pause()
        return False
    ui.clear()
    ui.banner()
    ui.title("TRANSACCIÓN FIRMADA")
    ui.ok("Archivo firmado creado:")
    print(f"    {output}")
    hashes = result.get("tx_hash_list") or []
    for tx_hash in hashes:
        print(f"    TXID: {tx_hash}")
    ui.warn(
        "Lleva este archivo a la máquina online y usa 'u) Enviar transacción "
        "firmada'. No lo transmitas desde la máquina offline."
    )
    ui.pause()
    return True


def submit_signed_transaction(
    ui: UI, settings: Settings, rpc: MoneroRPC, wallet: Wallet
) -> bool:
    if settings.offline:
        ui.error("Modo offline: no se puede transmitir. Reinicia sin --offline.")
        ui.pause()
        return False
    ui.clear()
    ui.banner()
    ui.title("ENVIAR TRANSACCIÓN FIRMADA")
    path_text = ui.ask("Archivo signed (ruta o nombre en outbox): ")
    try:
        path = resolve_tx_path(settings, path_text)
        payload = read_tx_payload(path)
        if payload.get("kind") != SIGNED_TX_KIND:
            raise BunkerError("El archivo no es una transacción firmada de este proyecto")
        signed_txset = str(payload.get("signed_txset") or "").strip()
        if not signed_txset:
            raise BunkerError("El archivo no contiene signed_txset")
        if payload.get("network") not in (None, settings.network):
            raise BunkerError(
                f"La transacción es de {payload.get('network')}, no de {settings.network}"
            )
    except BunkerError as exc:
        ui.error(str(exc))
        ui.pause()
        return False
    if ui.ask('Escribe exactamente "TRANSMITIR" para confirmar: ').strip() != "TRANSMITIR":
        ui.error("Transmisión cancelada.")
        ui.pause()
        return False
    try:
        with spinner("Transmitiendo transacción firmada..."):
            result = rpc.submit_transfer(signed_txset)
    except RPCError as exc:
        ui.error(f"El nodo rechazó la transacción: {exc}")
        ui.pause()
        return False
    except BunkerError as exc:
        ui.error(str(exc))
        ui.warn(
            "No reintentes a ciegas: verifica el historial/pool antes de intentar "
            "transmitir otra vez."
        )
        ui.pause()
        return False
    ui.clear()
    ui.banner()
    ui.title("TRANSACCIÓN TRANSMITIDA")
    hashes = result.get("tx_hash_list") or []
    if hashes:
        for tx_hash in hashes:
            ui.ok(f"TXID: {tx_hash}")
    else:
        ui.warn("El RPC no devolvió tx_hash_list; revisa el historial.")
    ui.pause()
    return True


def wallet_session(settings: Settings, ui: UI, wallet: Wallet) -> None:
    rpc: Optional[MoneroRPC] = None
    try:
        rpc = authenticate_wallet(settings, ui, wallet)
        if rpc is None:
            return
        if wallet.meta.get("seed_confirmed") is False:
            ui.warn(
                "Esta wallet no tiene la semilla confirmada. Se permite recibir, "
                "pero el envío queda bloqueado hasta verificarla."
            )
            ui.pause()
        try:
            address = rpc.get_address()
            balance = rpc.get_balance()
            height = rpc.get_height()
        except BunkerError as exc:
            ui.error(f"No se pudo leer la wallet: {exc}")
            ui.pause()
            return

        refreshed_at: Optional[str] = None
        if not settings.offline and not settings.no_refresh:
            refreshed = refresh_session(settings, ui, rpc, show_message=True)
            if refreshed is not None:
                balance, height, fresh = refreshed
                if fresh:
                    refreshed_at = _dt.datetime.now().strftime("%H:%M:%S")
                else:
                    refreshed_at = None
        elif settings.offline:
            ui.warn("Modo offline: solo se muestra la caché local.")

        idle_timeout = settings.idle_timeout if settings.idle_timeout > 0 else None
        while True:
            header = [
                f"Wallet: {wallet.name}"
                + ("   [watch-only]" if wallet_is_watch_only(wallet) else ""),
                f"Red: {settings.network}   Nodo: "
                + ("OFFLINE" if settings.offline else (settings.daemon_address or "-")),
                f"Dirección: {shorten(address)}",
                f"Saldo: {format_xmr(int(balance.get('balance', 0)))} XMR   "
                f"Disponible: {format_xmr(int(balance.get('unlocked_balance', 0)))} XMR",
                f"Altura: {height}   Actualizado: {refreshed_at or 'caché local'}",
            ]
            if wallet.meta.get("seed_confirmed") is False:
                header.append(
                    "Semilla NO confirmada: el envío está bloqueado hasta verificarla."
                )
            items = [
                MenuItem("Recibir (dirección + QR)", "receive", shortcut="1"),
                MenuItem(
                    "Preparar envío (sin firmar)"
                    if wallet_is_watch_only(wallet)
                    else "Enviar XMR",
                    "prepare" if wallet_is_watch_only(wallet) else "send",
                    shortcut="2",
                ),
                MenuItem("Actualizar saldo", "refresh", shortcut="3"),
                MenuItem(
                    "Historial de transacciones", "history", shortcut="4"
                ),
            ]
            if not wallet_is_watch_only(wallet):
                items.append(
                    MenuItem(
                        "Firmar transacción desde archivo",
                        "sign",
                        shortcut="f",
                    )
                )
            items.extend(
                [
                    MenuItem("Enviar transacción firmada", "submit", shortcut="u"),
                    MenuItem("Cerrar wallet y volver", "close", shortcut="5"),
                ]
            )
            choice = select_menu(
                ui,
                "LINUX WALLET BUNKER · SESIÓN",
                items,
                header=header,
                footer="↑/↓ mover · Enter seleccionar · ratón clic · q cerrar",
                timeout=idle_timeout,
            )
            if choice is None:
                break
            if choice == MENU_TIMEOUT:
                ui.warn(
                    "Sesión bloqueada por inactividad. La wallet se cerrará y "
                    "deberás introducir la contraseña de nuevo."
                )
                break
            try:
                if choice == "close":
                    break
                if choice == "receive":
                    show_receive(ui, settings, address)
                    ui.pause()
                elif choice == "send":
                    if settings.offline:
                        ui.warn("Modo offline: el envío está bloqueado.")
                        ui.pause()
                        continue
                    sent = show_send(ui, settings, rpc, wallet, balance)
                    if sent:
                        try:
                            balance = rpc.get_balance()
                            height = rpc.get_height()
                            refreshed_at = None
                        except BunkerError:
                            pass
                elif choice == "prepare":
                    show_prepare_unsigned(ui, settings, rpc, wallet, balance)
                elif choice == "sign":
                    sign_transaction_file(ui, settings, rpc, wallet)
                elif choice == "submit":
                    if submit_signed_transaction(ui, settings, rpc, wallet):
                        try:
                            balance = rpc.get_balance()
                            height = rpc.get_height()
                            refreshed_at = None
                        except BunkerError:
                            pass
                elif choice == "refresh":
                    refreshed = refresh_session(settings, ui, rpc, show_message=True)
                    if refreshed is not None:
                        balance, height, fresh = refreshed
                        refreshed_at = (
                            _dt.datetime.now().strftime("%H:%M:%S") if fresh else None
                        )
                    ui.pause()
                elif choice == "history":
                    show_history(ui, rpc, height)
            except UserCancelled:
                continue
    finally:
        if rpc is not None:
            with spinner("Cerrando wallet..."):
                rpc.close()


def wallet_menu(settings: Settings, ui: UI) -> None:
    while True:
        wallets = list_wallets(settings.data_dir)
        items: list[MenuItem] = []
        for index, wallet in enumerate(wallets, start=1):
            network = str(wallet.meta.get("network") or "").strip()
            hint_parts = []
            if network:
                hint_parts.append(network)
            if wallet_is_watch_only(wallet):
                hint_parts.append("watch-only")
            if wallet.meta.get("seed_confirmed") is False:
                hint_parts.append("semilla sin confirmar")
            items.append(
                MenuItem(
                    label=wallet.name,
                    hint=" · ".join(hint_parts),
                    shortcut=str(index) if index <= 9 else "",
                    value=("open", wallet),
                )
            )
        items.extend(
            [
                MenuItem(
                    label="Crear nueva wallet",
                    shortcut="n",
                    value=("create", None),
                ),
                MenuItem(
                    label="Restaurar/importar desde semilla",
                    shortcut="i",
                    value=("restore", None),
                ),
                MenuItem(
                    label="Crear watch-only (solo ver)",
                    shortcut="w",
                    value=("watch", None),
                ),
                MenuItem(
                    label="Recargar lista",
                    shortcut="r",
                    value=("reload", None),
                ),
                MenuItem(
                    label="Salir",
                    shortcut="q",
                    value=("quit", None),
                ),
            ]
        )
        header = [
            f"Wallets encontradas: {len(wallets)}",
            f"Motor: {settings.monero_version or 'no detectado'}",
            f"Datos: {settings.data_dir}",
        ]
        if not wallets:
            header.append("No hay wallets todavía.")
        choice = select_menu(
            ui,
            "LINUX WALLET BUNKER · WALLETS",
            items,
            header=header,
            footer="↑/↓ mover · Enter abrir · ratón clic · n/i/w/r · q salir",
        )
        if choice is None or choice == MENU_TIMEOUT:
            return
        action, wallet = choice
        if action == "quit":
            return
        if action == "reload":
            continue
        try:
            if action == "create":
                create_wallet_flow(settings, ui)
                continue
            if action == "restore":
                restore_wallet_flow(settings, ui)
                continue
            if action == "watch":
                create_watch_only_flow(settings, ui)
                continue
            if action == "open" and isinstance(wallet, Wallet):
                wallet_session(settings, ui, wallet)
        except UserCancelled:
            continue


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def build_qr_command(qrencode: str, uri: str, mode: str = "UTF8") -> list[str]:
    return [qrencode, "-t", mode, "-m", "1", "-o", "-", uri]


# ---------------------------------------------------------------------------
# Bootstrap idempotente de dependencias (--install-deps/--uninstall-deps)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class DepsPaths:
    mode: str
    prefix: Path
    bin_dir: Path
    cache_dir: Path
    manifest: Path


def _deps_paths(mode: str) -> DepsPaths:
    if mode == "system":
        prefix = Path(os.environ.get("BUNKER_DEPS_PREFIX", "/opt/linux-wallet-bunker-monero"))
        bin_dir = Path(os.environ.get("BUNKER_DEPS_BIN_DIR", "/usr/local/bin"))
        cache_dir = Path(os.environ.get("BUNKER_DEPS_CACHE", "/var/cache/linux-wallet-bunker"))
        manifest = Path(
            os.environ.get(
                "BUNKER_DEPS_MANIFEST", "/etc/linux-wallet-bunker/install-deps.json"
            )
        )
    else:
        prefix = Path(
            os.environ.get(
                "BUNKER_DEPS_PREFIX",
                str(Path.home() / ".local" / "opt" / "linux-wallet-bunker-monero"),
            )
        )
        bin_dir = Path(
            os.environ.get("BUNKER_DEPS_BIN_DIR", str(Path.home() / ".local" / "bin"))
        )
        cache_dir = Path(
            os.environ.get(
                "BUNKER_DEPS_CACHE", str(Path.home() / ".cache" / "linux-wallet-bunker")
            )
        )
        manifest = Path(
            os.environ.get(
                "BUNKER_DEPS_MANIFEST",
                str(
                    Path.home()
                    / ".local"
                    / "share"
                    / "linux-wallet-bunker"
                    / "install-deps.json"
                ),
            )
        )
    return DepsPaths(mode, prefix, bin_dir, cache_dir, manifest)


def _run_command(
    command: list[Any],
    dry_run: bool = False,
    capture: bool = False,
    cwd: Optional[Path] = None,
) -> Optional[subprocess.CompletedProcess[str]]:
    printable = " ".join(shlex.quote(str(part)) for part in command)
    print(f"+ {printable}")
    if dry_run:
        return None
    try:
        return subprocess.run(
            [str(part) for part in command],
            check=True,
            cwd=str(cwd) if cwd is not None else None,
            text=True,
            capture_output=capture,
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise BunkerError(
            f"Falló: {printable}" + (f"\n{detail}" if detail else "")
        ) from exc


def _ensure_dep_command(
    command: str, package: str, mode: str, dry_run: bool, optional: bool = False
) -> bool:
    if shutil.which(command):
        return True
    if mode == "system" and os.geteuid() == 0:
        _run_command(["apt-get", "update", "-qq"], dry_run=dry_run)
        _run_command(
            ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", package],
            dry_run=dry_run,
        )
        if shutil.which(command):
            return True
    if optional:
        print(f"  [!] {command} no está instalado (opcional).")
        return False
    raise BunkerError(
        f"Falta '{command}'. Instálalo con: sudo apt install {package}"
    )


def _dep_version(path: Path) -> Optional[str]:
    try:
        result = subprocess.run(
            [str(path), "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    output = (result.stdout or "") + (result.stderr or "")
    line = next((item.strip() for item in output.splitlines() if item.strip()), "")
    if result.returncode != 0 and not line:
        return None
    return line or None


def _find_existing_monero(paths: DepsPaths) -> Optional[Path]:
    candidates: list[Path] = []
    env_binary = os.environ.get("BUNKER_RPC_BINARY")
    if env_binary:
        candidates.append(Path(env_binary).expanduser())
    which = shutil.which("monero-wallet-rpc")
    if which:
        candidates.append(Path(which))
    candidates.extend(
        [
            paths.bin_dir / "monero-wallet-rpc",
            paths.prefix / "monero-wallet-rpc",
            Path(__file__).resolve().parent / "bin" / "monero-wallet-rpc",
        ]
    )
    home_prefix = str(Path.home().resolve())
    for candidate in candidates:
        if paths.mode == "system":
            try:
                if str(candidate.resolve()).startswith(home_prefix + os.sep):
                    continue
            except OSError:
                pass
        if candidate.is_file() and _dep_version(candidate):
            return candidate
    return None


def _print_deps_check(paths: DepsPaths, monero: Optional[Path]) -> None:
    print(f"Python:   {sys.version.split()[0]}")
    openssl = shutil.which("openssl")
    openssl_version = None
    if openssl:
        try:
            result = subprocess.run(
                [openssl, "version"], capture_output=True, text=True, timeout=10, check=False
            )
            openssl_version = (result.stdout or result.stderr or "").strip() or None
        except (OSError, subprocess.SubprocessError):
            openssl_version = None
    print("OpenSSL:  " + (openssl_version or "FALTA (requerido para TLS)"))
    qrencode = shutil.which("qrencode")
    qrencode_version = _dep_version(Path(qrencode)) if qrencode else None
    print("qrencode: " + (qrencode_version or "FALTA (opcional, sin QR)"))
    if monero:
        print(f"Monero:   {_dep_version(monero)} ({monero})")
    else:
        print("Monero:   FALTA monero-wallet-rpc")
    print(f"Modo:     {paths.mode} (prefijo: {paths.prefix})")


def _link_monero_bins(paths: DepsPaths) -> None:
    paths.bin_dir.mkdir(parents=True, exist_ok=True)
    for name in MONERO_BIN_NAMES:
        source = paths.prefix / name
        if not source.is_file():
            continue
        destination = paths.bin_dir / name
        if destination.exists() or destination.is_symlink():
            if destination.is_symlink():
                with contextlib.suppress(OSError):
                    destination.unlink()
            else:
                print(f"  [!] {destination} existe y no es un symlink; no se toca.")
                continue
        with contextlib.suppress(OSError):
            os.symlink(source, destination)
        print(f"  {destination} -> {source}")


def _ensure_user_path(paths: DepsPaths, dry_run: bool, no_path: bool) -> None:
    if paths.mode != "user" or no_path:
        return
    if str(paths.bin_dir) in os.environ.get("PATH", "").split(os.pathsep):
        return
    profile = Path.home() / ".profile"
    content = profile.read_text(encoding="utf-8") if profile.exists() else ""
    if PATH_MARKER_START in content:
        return
    block = (
        f"\n{PATH_MARKER_START}\n"
        f'case ":$PATH:" in *":{paths.bin_dir}:"*) ;; '
        f'*) export PATH="{paths.bin_dir}:$PATH" ;; esac\n'
        f"{PATH_MARKER_END}\n"
    )
    print(f"+ añadir {paths.bin_dir} a {profile}")
    if dry_run:
        print(block)
        return
    with profile.open("a", encoding="utf-8") as handle:
        handle.write(block)


def _remove_user_path(paths: DepsPaths, dry_run: bool) -> None:
    if paths.mode != "user":
        return
    profile = Path.home() / ".profile"
    if not profile.exists():
        return
    lines = profile.read_text(encoding="utf-8").splitlines(keepends=True)
    output: list[str] = []
    inside = False
    changed = False
    for line in lines:
        if line.strip() == PATH_MARKER_START:
            inside = True
            changed = True
            continue
        if line.strip() == PATH_MARKER_END:
            inside = False
            continue
        if not inside:
            output.append(line)
    if changed and not dry_run:
        profile.write_text("".join(output), encoding="utf-8")
    print(f"+ limpiar PATH en {profile}")


def _write_manifest(paths: DepsPaths, source: str, dry_run: bool) -> None:
    payload = {
        "mode": paths.mode,
        "prefix": str(paths.prefix),
        "bin_dir": str(paths.bin_dir),
        "source": source,
        "installed_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
    }
    print(f"+ escribir manifiesto {paths.manifest}")
    if dry_run:
        return
    paths.manifest.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(paths.manifest.parent, 0o700 if paths.mode == "user" else 0o755)
    fd = os.open(paths.manifest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def _install_tree(source: Path, prefix: Path, dry_run: bool) -> None:
    print(f"+ instalar {source} en {prefix}")
    if dry_run:
        return
    prefix.parent.mkdir(parents=True, exist_ok=True)
    staging = prefix.with_name(prefix.name + ".new")
    if staging.exists():
        shutil.rmtree(staging)
    shutil.copytree(source, staging)
    if prefix.exists():
        shutil.rmtree(prefix)
    os.replace(staging, prefix)


def _download_monero_archive(paths: DepsPaths, archive: Path, dry_run: bool) -> None:
    if dry_run:
        print(f"+ descargar/reutilizar Monero CLI en {archive}")
        return
    if archive.exists():
        try:
            with tarfile.open(archive, "r:bz2") as handle:
                handle.getmembers()
            print(f"  Reutilizando {archive}")
            return
        except (OSError, tarfile.TarError):
            print(f"  [!] {archive} está corrupto; se borra.")
            if not dry_run:
                archive.unlink(missing_ok=True)
    paths.cache_dir.mkdir(parents=True, exist_ok=True)
    part = archive.with_name(archive.name + ".part")
    command = [
        "curl",
        "-fL",
        "--retry",
        "5",
        "--retry-delay",
        "3",
        "--continue-at",
        "-",
        "-o",
        part,
        MONERO_DOWNLOAD_URL,
    ]
    print(f"+ descargar Monero CLI oficial en {archive}")
    if dry_run:
        return
    try:
        _run_command(command)
    except BunkerError:
        part.unlink(missing_ok=True)
        command = [
            "curl",
            "-fL",
            "--retry",
            "5",
            "--retry-delay",
            "3",
            "-o",
            part,
            MONERO_DOWNLOAD_URL,
        ]
        _run_command(command)
    os.replace(part, archive)


def _extract_official(paths: DepsPaths, archive: Path, dry_run: bool) -> str:
    if dry_run:
        print(f"+ extraer {archive} en {paths.prefix}")
        return "official"
    temp_dir = Path(tempfile.mkdtemp(prefix="monero-extract-", dir=paths.cache_dir))
    try:
        with tarfile.open(archive, "r:bz2") as handle:
            root = temp_dir.resolve()
            for member in handle.getmembers():
                target = (temp_dir / member.name).resolve()
                if root not in target.parents and target != root:
                    raise BunkerError("El tarball contiene una ruta insegura")
            handle.extractall(temp_dir)
        binary = next(temp_dir.rglob("monero-wallet-rpc"), None)
        if binary is None:
            raise BunkerError("No se encontró monero-wallet-rpc en el tarball")
        source = binary.parent
        if not _dep_version(source / "monero-wallet-rpc"):
            raise BunkerError(
                "El binario oficial no puede ejecutarse; faltan bibliotecas del sistema"
            )
        _install_tree(source, paths.prefix, dry_run=False)
        return "official"
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def _apt_wrapper(name: str) -> str:
    return f"""#!/bin/sh
SELF=$(readlink -f -- "$0" 2>/dev/null || printf '%s' "$0")
HERE=$(CDPATH= cd -- "$(dirname -- "$SELF")" && pwd)
export LD_LIBRARY_PATH="$HERE/usr/lib/x86_64-linux-gnu:$HERE/usr/lib${{LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}}"
exec "$HERE/usr/bin/{name}" "$@"
"""


def _install_from_apt(paths: DepsPaths, dry_run: bool) -> str:
    apt_dir = paths.cache_dir / "apt"
    if dry_run:
        print(f"+ apt-get download {' '.join(MONERO_APT_PACKAGES)} en {apt_dir}")
        print(f"+ dpkg-deb -x *.deb {paths.prefix}")
        return "apt"
    apt_dir.mkdir(parents=True, exist_ok=True)
    packages = list(MONERO_APT_PACKAGES)
    missing = [
        package
        for package in packages
        if not list(apt_dir.glob(f"{package}_*.deb"))
    ]
    if missing:
        _run_command(["apt-get", "download", *missing], cwd=apt_dir)
    temp_dir = Path(tempfile.mkdtemp(prefix="monero-apt-", dir=paths.cache_dir))
    try:
        for deb in apt_dir.glob("*.deb"):
            _run_command(["dpkg-deb", "-x", deb, temp_dir / "root"], capture=True)
        source = temp_dir / "root" / "usr"
        if not (source / "bin" / "monero-wallet-rpc").is_file():
            raise BunkerError("El paquete monero no contiene monero-wallet-rpc")
        staging = paths.prefix.with_name(paths.prefix.name + ".new")
        if staging.exists():
            shutil.rmtree(staging)
        staging.mkdir(parents=True)
        shutil.copytree(source, staging / "usr")
        for name in MONERO_BIN_NAMES:
            if (staging / "usr" / "bin" / name).is_file():
                wrapper = staging / name
                wrapper.write_text(_apt_wrapper(name), encoding="utf-8")
                os.chmod(wrapper, 0o755)
        if paths.prefix.exists():
            shutil.rmtree(paths.prefix)
        os.replace(staging, paths.prefix)
        return "apt"
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def _install_deps(args: argparse.Namespace, ui: UI) -> int:
    if args.user and args.system:
        raise BunkerError("Usa solo uno de --user/--system")
    mode = "system" if args.system else "user" if args.user else (
        "system" if os.geteuid() == 0 else "user"
    )
    if mode == "system" and os.geteuid() != 0 and not args.dry_run:
        raise BunkerError("--system requiere root")
    paths = _deps_paths(mode)

    _ensure_dep_command("openssl", "openssl", mode, args.dry_run)
    _ensure_dep_command("qrencode", "qrencode", mode, args.dry_run, optional=True)
    if args.from_apt:
        _ensure_dep_command("apt-get", "apt", mode, args.dry_run)
        _ensure_dep_command("dpkg-deb", "dpkg", mode, args.dry_run)
    else:
        _ensure_dep_command("curl", "curl", mode, args.dry_run)

    existing = _find_existing_monero(paths)
    if existing and not args.force:
        print(f"monero-wallet-rpc ya funciona: {existing}")
        _print_deps_check(paths, existing)
        _ensure_user_path(paths, args.dry_run, args.no_path)
        return 0

    if args.archive and args.from_apt:
        raise BunkerError("--archive no se combina con --from-apt")
    if args.archive:
        archive = Path(args.archive).expanduser()
        if not archive.is_file():
            raise BunkerError(f"No existe el archivo: {archive}")
    else:
        archive = paths.cache_dir / "monero-linux-x64.tar.bz2"

    print(f"Instalando Monero CLI ({mode})...")
    if args.from_apt:
        source = _install_from_apt(paths, args.dry_run)
    else:
        _download_monero_archive(paths, archive, args.dry_run)
        source = _extract_official(paths, archive, args.dry_run)

    if not args.dry_run:
        _link_monero_bins(paths)
        installed = paths.prefix / "monero-wallet-rpc"
        if not _dep_version(installed):
            ldd = subprocess.run(
                ["ldd", str(paths.prefix / "usr" / "bin" / "monero-wallet-rpc")],
                capture_output=True,
                text=True,
                check=False,
            )
            missing = [
                line.strip()
                for line in (ldd.stdout or "").splitlines()
                if "not found" in line
            ]
            detail = "\n".join(missing)
            raise BunkerError(
                "monero-wallet-rpc no puede ejecutarse; faltan bibliotecas."
                + (f"\n{detail}" if detail else "")
            )
        _ensure_user_path(paths, dry_run=False, no_path=args.no_path)
        _write_manifest(paths, source, dry_run=False)
        print(f"Instalado: {_dep_version(installed)}")
        print(f"Symlink:   {paths.bin_dir / 'monero-wallet-rpc'}")
        _print_deps_check(paths, installed)
        print("Listo. Prueba: ./bunker.py --allow-unencrypted")
    return 0


def _check_deps(args: argparse.Namespace) -> int:
    mode = "system" if args.system else "user" if args.user else (
        "system" if os.geteuid() == 0 else "user"
    )
    paths = _deps_paths(mode)
    existing = _find_existing_monero(paths)
    _print_deps_check(paths, existing)
    return 0 if existing and shutil.which("openssl") else 1


def _uninstall_deps(args: argparse.Namespace, ui: UI) -> int:
    if args.user and args.system:
        raise BunkerError("Usa solo uno de --user/--system")
    mode = "system" if args.system else "user" if args.user else (
        "system" if os.geteuid() == 0 else "user"
    )
    if mode == "system" and os.geteuid() != 0 and not args.dry_run:
        raise BunkerError("--system requiere root")
    paths = _deps_paths(mode)

    print(f"Desinstalando Monero CLI local ({mode})...")
    for name in MONERO_BIN_NAMES:
        destination = paths.bin_dir / name
        if destination.is_symlink():
            target = destination.resolve()
            if target == (paths.prefix / name).resolve() or paths.prefix in target.parents:
                print(f"+ rm {destination}")
                if not args.dry_run:
                    destination.unlink(missing_ok=True)
    if paths.prefix.exists():
        print(f"+ rm -rf {paths.prefix}")
        if not args.dry_run:
            shutil.rmtree(paths.prefix)
    else:
        print(f"  {paths.prefix} no existe; nada que borrar")
    _remove_user_path(paths, args.dry_run)
    if args.purge_cache and paths.cache_dir.exists():
        print(f"+ rm -rf {paths.cache_dir}")
        if not args.dry_run:
            shutil.rmtree(paths.cache_dir)
    if paths.manifest.exists():
        print(f"+ rm {paths.manifest}")
        if not args.dry_run:
            paths.manifest.unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                if not any(paths.manifest.parent.iterdir()):
                    paths.manifest.parent.rmdir()
    print("No se tocan wallets, data-dir ni paquetes del sistema (qrencode/openssl).")
    return 0


def _install_signal_handlers() -> None:
    def handler(signum: int, frame: Any) -> None:
        raise KeyboardInterrupt

    for sig in (signal.SIGTERM, signal.SIGHUP):
        with contextlib.suppress(ValueError, OSError):
            signal.signal(sig, handler)


def _harden_process() -> None:
    """Reduce la exposición de secretos en core dumps y /proc."""
    if resource is not None:
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (OSError, ValueError):
            pass
    if _LIBC is not None:
        try:
            PR_SET_DUMPABLE = 4
            _LIBC.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
        except (OSError, AttributeError):
            pass


def _daemon_is_loopback(address: str) -> bool:
    host = address.rsplit(":", 1)[0].strip("[]").lower()
    return host in ("localhost", "::1") or host.startswith("127.")


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    ui = UI()

    if args.install_deps or args.check_deps or args.uninstall_deps:
        try:
            if args.check_deps:
                return _check_deps(args)
            if args.uninstall_deps:
                return _uninstall_deps(args, ui)
            return _install_deps(args, ui)
        except (BunkerError, OSError) as exc:
            ui.error(str(exc))
            return 1
        except KeyboardInterrupt:
            print()
            ui.warn("Instalación interrumpida.")
            return 130

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        ui.error(
            "Linux Wallet Bunker requiere una terminal interactiva (TTY). "
            "No ejecutes la TUI con la salida redirigida a un log o un pipe."
        )
        return 4
    _harden_process()
    _install_signal_handlers()
    lock_fd: Optional[int] = None
    try:
        settings = load_settings(args)
        ensure_data_dir(settings)
        check_encryption(settings, ui)
        resolve_dependencies(settings, ui)
        if settings.trusted_daemon and not settings.offline and not _daemon_is_loopback(
            settings.daemon_address or ""
        ):
            ui.warn(
                "trusted_daemon está activo con un nodo no local. Eso amplía lo que "
                "el nodo puede decirle a la wallet; úsalo solo en un nodo propio."
            )
        lock_fd = acquire_lock(settings)
        wallet_menu(settings, ui)
        return 0
    except UserCancelled as exc:
        ui.warn(str(exc))
        return 0
    except ConfigError as exc:
        ui.error(f"Configuración: {exc}")
        return 2
    except DependencyError as exc:
        ui.error(str(exc))
        return 3
    except BunkerError as exc:
        ui.error(str(exc))
        return 1
    except KeyboardInterrupt:
        print()
        ui.warn("Interrumpido por el usuario.")
        return 130
    finally:
        release_lock(lock_fd)


if __name__ == "__main__":
    sys.exit(main())
