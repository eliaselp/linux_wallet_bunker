#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Elías Eduardo Liranza Pérez (eliaselp)
#
# Espejo inverso de la instalación idempotente de dependencias.
# La lógica vive en bunker.py (--uninstall-deps); este archivo es la entrada
# explícita solicitada y acepta los mismos flags:
#
#   ./uninstall.sh                      # usuario actual
#   sudo ./uninstall.sh --system        # instalación en /opt y /usr/local
#   ./uninstall.sh --dry-run            # muestra lo que haría
#   ./uninstall.sh --purge-cache        # borra también la caché de descargas
#
# No borra wallets ni el data-dir. No desinstala qrencode/openssl del sistema.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BUNKER="${SCRIPT_DIR}/bunker.py"

if [[ ! -f "$BUNKER" ]]; then
  echo "No encuentro $BUNKER" >&2
  echo "Ejecuta este script desde el repositorio o pasa por bunker.py --uninstall-deps." >&2
  exit 1
fi

exec python3 "$BUNKER" --uninstall-deps "$@"
