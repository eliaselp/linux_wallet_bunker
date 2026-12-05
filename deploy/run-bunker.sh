#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Elías Eduardo Liranza Pérez (eliaselp)
#
# Lanzador para la cuenta dedicada. Lee /etc/linux-wallet-bunker.conf.
# Si AppArmor está disponible, entra en el perfil linux-wallet-bunker.
set -euo pipefail

CONFIG_FILE="${BUNKER_CONFIG_FILE:-/etc/linux-wallet-bunker.conf}"
if [[ -r "$CONFIG_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$CONFIG_FILE"
fi

APP_DIR="${APP_DIR:-/opt/linux_wallet_bunker}"
DATA_DIR="${BUNKER_DATA_DIR:-${DATA_DIR:-/media/bunker/data}}"
PYTHON="${PYTHON:-/usr/bin/python3}"

if [[ ! -x "$PYTHON" ]]; then
  echo "No existe $PYTHON" >&2
  exit 1
fi
if [[ ! -r "$APP_DIR/bunker.py" ]]; then
  echo "No existe $APP_DIR/bunker.py" >&2
  exit 1
fi
if [[ ! -d "$DATA_DIR" ]]; then
  echo "No existe el data-dir $DATA_DIR" >&2
  exit 1
fi

if [[ "${BUNKER_ALLOW_UNCONFINED:-0}" != "1" ]] && command -v aa-exec >/dev/null 2>&1; then
  # Si el perfil no está cargado, aa-exec fallará y el lanzador se detiene.
  exec aa-exec -p linux-wallet-bunker -- \
    "$PYTHON" "$APP_DIR/bunker.py" --data-dir "$DATA_DIR" "$@"
fi

if [[ "${BUNKER_ALLOW_UNCONFINED:-0}" == "1" ]]; then
  echo "AVISO: ejecutando sin AppArmor (BUNKER_ALLOW_UNCONFINED=1)." >&2
fi
exec "$PYTHON" "$APP_DIR/bunker.py" --data-dir "$DATA_DIR" "$@"
