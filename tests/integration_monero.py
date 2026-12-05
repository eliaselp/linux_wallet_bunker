#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Elías Eduardo Liranza Pérez (eliaselp)
"""Prueba de integración real contra monero-wallet-rpc.

No se ejecuta en CI porque requiere el binario oficial de Monero y sus
bibliotecas. Uso:

    export MONERO_WALLET_RPC=/ruta/a/monero-wallet-rpc
    export LD_LIBRARY_PATH=/ruta/a/libs   # si hace falta
    python3 tests/integration_monero.py

El script crea wallets de prueba en un directorio temporal, verifica TLS,
creación, apertura, validación de dirección y restauración desde la semilla.
No toca wallets reales.
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import bunker  # noqa: E402


def main() -> int:
    rpc_binary = os.environ.get("MONERO_WALLET_RPC") or shutil.which(
        "monero-wallet-rpc"
    )
    if not rpc_binary:
        print("Falta MONERO_WALLET_RPC o monero-wallet-rpc en PATH", file=sys.stderr)
        return 2
    openssl = shutil.which("openssl")
    if not openssl:
        print("Falta openssl para TLS", file=sys.stderr)
        return 2
    base = Path(tempfile.mkdtemp(prefix="bunker-integration-", dir="/tmp"))
    try:
        settings = bunker.Settings(
            data_dir=base,
            offline=True,
            rpc_binary=str(Path(rpc_binary).resolve()),
            openssl_path=str(Path(openssl).resolve()),
            rpc_tls=True,
            startup_timeout=180,
        )
        original = base / "original"
        original.mkdir(mode=0o700)
        password = "testpass123456"

        print("[1/5] Creando wallet con TLS...")
        rpc = bunker.MoneroRPC(settings, original, "original")
        rpc.start()
        rpc.create_wallet("original", password)
        seed = rpc.query_seed()
        address = rpc.get_address()
        validation = rpc.validate_address(address)
        assert validation.get("valid"), validation
        rpc.close()
        print("      address:", address)

        print("[2/5] Abriendo la wallet de nuevo...")
        rpc = bunker.MoneroRPC(settings, original, "original")
        rpc.start()
        rpc.open_wallet("original", password)
        assert rpc.get_address() == address
        rpc.close()

        print("[3/5] Restaurando desde la semilla...")
        restored = base / "restored"
        restored.mkdir(mode=0o700)
        rpc = bunker.MoneroRPC(settings, restored, "restored")
        rpc.start()
        result = rpc.restore_wallet(
            "restored", password, seed, restore_height=0, language="English"
        )
        assert result.get("address") == address, result
        assert rpc.get_address() == address
        rpc.close()

        print("[4/5] Historial vacío...")
        rpc = bunker.MoneroRPC(settings, original, "original")
        rpc.start()
        rpc.open_wallet("original", password)
        try:
            rpc.get_transfers()
        except bunker.RPCError:
            print("      get_transfers no disponible en modo offline (esperado)")
        rpc.close()

        print("[5/5] OK: creación, apertura, validación y restauración coinciden.")
        return 0
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
