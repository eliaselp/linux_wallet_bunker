#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Elías Eduardo Liranza Pérez (eliaselp)
#
# Instala Linux Wallet Bunker para una cuenta dedicada en una VT de texto,
# con perfil AppArmor y lanzador. Pensado para Debian/Ubuntu.
#
# Uso (como root):
#   sudo ./deploy/setup-dedicated-user.sh --data-dir /media/bunker/data
#
# Opciones:
#   --data-dir DIR          Volumen cifrado ya montado (obligatorio)
#   --user NAME             Cuenta dedicada (defecto: bunker)
#   --app-dir DIR           Copia root-owned del código (defecto: /opt/linux_wallet_bunker)
#   --enable-vt-autologin   Auto-login en tty3 (sin contraseña de OS)
#   --skip-apparmor         No instalar/cargar el perfil AppArmor
#   --dry-run               Muestra los comandos sin ejecutarlos
#   -h, --help
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"

APP_USER="${BUNKER_USER:-bunker}"
APP_DIR="${BUNKER_APP_DIR:-/opt/linux_wallet_bunker}"
DATA_DIR=""
ENABLE_VT=0
SKIP_APPARMOR=0
DRY_RUN=0

usage() {
  sed -n '2,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --data-dir)
      DATA_DIR="${2:-}"; shift 2 ;;
    --user)
      APP_USER="${2:-}"; shift 2 ;;
    --app-dir)
      APP_DIR="${2:-}"; shift 2 ;;
    --enable-vt-autologin)
      ENABLE_VT=1; shift ;;
    --skip-apparmor)
      SKIP_APPARMOR=1; shift ;;
    --dry-run)
      DRY_RUN=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "Opción desconocida: $1" >&2
      usage >&2
      exit 2 ;;
  esac
done

if [[ -z "$DATA_DIR" ]]; then
  echo "Falta --data-dir" >&2
  usage >&2
  exit 2
fi
if [[ "$APP_USER" == "root" || -z "$APP_USER" ]]; then
  echo "El usuario dedicado no puede ser root ni estar vacío" >&2
  exit 2
fi
if [[ "$APP_DIR" == "/" || -z "$APP_DIR" ]]; then
  echo "APP_DIR inválido" >&2
  exit 2
fi
if [[ ! -d "$DATA_DIR" ]]; then
  echo "El data-dir no existe: $DATA_DIR" >&2
  echo "Monta el volumen cifrado y crea el directorio antes de instalar." >&2
  exit 2
fi
if [[ -L "$DATA_DIR" ]]; then
  echo "El data-dir no debe ser un symlink: $DATA_DIR" >&2
  exit 2
fi
DATA_DIR="$(readlink -f -- "$DATA_DIR")"
if [[ "$DATA_DIR" == "/" || "$DATA_DIR" == "$HOME" ]]; then
  echo "DATA_DIR inseguro: $DATA_DIR" >&2
  exit 2
fi
if [[ "$DATA_DIR" == *"|"* || "$DATA_DIR" == *"&"* || "$APP_DIR" == *"|"* || "$APP_DIR" == *"&"* ]]; then
  echo "Las rutas no pueden contener | ni & (se usan para renderizar AppArmor)" >&2
  exit 2
fi

if [[ "$DRY_RUN" -ne 1 && "$(id -u)" -ne 0 ]]; then
  echo "Ejecuta este instalador como root (o usa --dry-run)." >&2
  exit 1
fi

for command in python3 install rsync sed; do
  if ! command -v "$command" >/dev/null 2>&1; then
    echo "Falta el comando: $command" >&2
    exit 1
  fi
done
if [[ ! -f "$SOURCE_DIR/bunker.py" ]]; then
  echo "No encuentro $SOURCE_DIR/bunker.py" >&2
  exit 1
fi

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '+ '
    printf '%q ' "$@"
    printf '\n'
  else
    "$@"
  fi
}

write_file() {
  local destination="$1"
  local mode="$2"
  local owner="$3"
  local group="$4"
  local source="$5"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '+ install -m %s -o %s -g %s %q %q\n' "$mode" "$owner" "$group" "$source" "$destination"
  else
    install -m "$mode" -o "$owner" -g "$group" "$source" "$destination"
  fi
}

echo "== Linux Wallet Bunker: instalación dedicada =="
echo "  usuario : $APP_USER"
echo "  app dir : $APP_DIR"
echo "  data dir: $DATA_DIR"
findmnt -T "$DATA_DIR" -no SOURCE,FSTYPE 2>/dev/null || true
echo

if id -u "$APP_USER" >/dev/null 2>&1; then
  echo "El usuario $APP_USER ya existe."
else
  run useradd --create-home --home-dir "/var/lib/$APP_USER" \
    --shell /bin/bash --comment "Linux Wallet Bunker" "$APP_USER"
fi
HOME_DIR="$(getent passwd "$APP_USER" | cut -d: -f6 || true)"
HOME_DIR="${HOME_DIR:-/var/lib/$APP_USER}"
if [[ "$DRY_RUN" -eq 1 ]]; then
  HOME_DIR="/var/lib/$APP_USER"
fi

INSTALLED_DIR="$APP_DIR"
if [[ "$DRY_RUN" -eq 1 ]]; then
  INSTALLED_DIR="$SOURCE_DIR"
fi

# Código root-owned y no escribible por el usuario.
run install -d -o root -g root -m 0755 "$APP_DIR"
run rsync -a --delete \
  --exclude=.git --exclude=data --exclude=__pycache__ --exclude='*.pyc' \
  "$SOURCE_DIR/" "$APP_DIR/"
run chown -R root:root "$APP_DIR"
run chmod -R go-w "$APP_DIR"

# Datos: solo el usuario dedicado, 0700.
run chown -R "$APP_USER:$APP_USER" "$DATA_DIR"
run chmod 700 "$DATA_DIR"

if [[ ! -f "$DATA_DIR/bunker.conf" ]]; then
  write_file "$DATA_DIR/bunker.conf" 0600 "$APP_USER" "$APP_USER" \
    "$INSTALLED_DIR/bunker.conf.example"
  echo "Creado $DATA_DIR/bunker.conf desde el ejemplo; edítalo antes de usar."
fi

# Lanzador y configuración del sistema.
run install -d -o root -g root -m 0755 /usr/local/bin
run install -m 0755 -o root -g root \
  "$INSTALLED_DIR/deploy/run-bunker.sh" /usr/local/bin/linux-wallet-bunker
if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '+ write /etc/linux-wallet-bunker.conf\n'
else
  {
    echo "APP_DIR=$APP_DIR"
    echo "DATA_DIR=$DATA_DIR"
    if [[ "$SKIP_APPARMOR" -eq 1 ]]; then
      echo "BUNKER_ALLOW_UNCONFINED=1"
    fi
  } > /etc/linux-wallet-bunker.conf
  chmod 0644 /etc/linux-wallet-bunker.conf
  chown root:root /etc/linux-wallet-bunker.conf
fi

# AppArmor: el perfil se renderiza con las rutas reales.
if [[ "$SKIP_APPARMOR" -eq 0 ]]; then
  if ! command -v apparmor_parser >/dev/null 2>&1 || ! command -v aa-exec >/dev/null 2>&1; then
    echo "AppArmor no está disponible. Instala apparmor o usa --skip-apparmor." >&2
    exit 1
  fi
  RPC_BINARY="$(command -v monero-wallet-rpc || true)"
  OPENSSL_BINARY="$(command -v openssl || true)"
  QRENCODE_BINARY="$(command -v qrencode || true)"
  RPC_BINARY="${RPC_BINARY:-/usr/bin/monero-wallet-rpc}"
  OPENSSL_BINARY="${OPENSSL_BINARY:-/usr/bin/openssl}"
  QRENCODE_BINARY="${QRENCODE_BINARY:-/usr/bin/qrencode}"
  TMP_PROFILE="$(mktemp)"
  sed \
    -e "s|@APP_DIR@|$APP_DIR|g" \
    -e "s|@DATA_DIR@|$DATA_DIR|g" \
    -e "s|@RPC_BINARY@|$RPC_BINARY|g" \
    -e "s|@OPENSSL_BINARY@|$OPENSSL_BINARY|g" \
    -e "s|@QRENCODE_BINARY@|$QRENCODE_BINARY|g" \
    "$INSTALLED_DIR/deploy/apparmor/linux-wallet-bunker.in" > "$TMP_PROFILE"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '+ install -m 0644 %q /etc/apparmor.d/linux-wallet-bunker\n' "$TMP_PROFILE"
    printf '+ apparmor_parser -Q -T %q\n' "$TMP_PROFILE"
    printf '+ apparmor_parser -r /etc/apparmor.d/linux-wallet-bunker\n'
    rm -f "$TMP_PROFILE"
  else
    install -m 0644 -o root -g root "$TMP_PROFILE" /etc/apparmor.d/linux-wallet-bunker
    rm -f "$TMP_PROFILE"
    apparmor_parser -Q -T /etc/apparmor.d/linux-wallet-bunker
    apparmor_parser -r /etc/apparmor.d/linux-wallet-bunker
    echo "Perfil AppArmor cargado: linux-wallet-bunker"
  fi
else
  echo "AppArmor omitido. Para ejecutar: BUNKER_ALLOW_UNCONFINED=1 linux-wallet-bunker"
fi

# Perfil de login de la VT y auto-login opcional.
if [[ "$ENABLE_VT" -eq 1 ]]; then
  run install -d -o root -g root -m 0755 \
    /etc/systemd/system/getty@tty3.service.d
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '+ render getty@tty3 autologin for %s\n' "$APP_USER"
  else
    sed "s|@BUNKER_USER@|$APP_USER|g" \
      "$INSTALLED_DIR/deploy/systemd/getty-autologin.conf.in" \
      > /etc/systemd/system/getty@tty3.service.d/autologin.conf
    chmod 0644 /etc/systemd/system/getty@tty3.service.d/autologin.conf
    systemctl daemon-reload
    systemctl enable getty@tty3.service
  fi
  if [[ -f "$HOME_DIR/.bash_profile" ]]; then
    echo "Ya existe $HOME_DIR/.bash_profile; añade manualmente el lanzador de deploy/bash_profile."
  else
    write_file "$HOME_DIR/.bash_profile" 0644 "$APP_USER" "$APP_USER" \
      "$INSTALLED_DIR/deploy/bash_profile"
  fi
  echo "Auto-login en tty3 configurado. Cambia con Ctrl+Alt+F3."
else
  echo "Login de la VT: inicia sesión como $APP_USER en tty3 y ejecuta linux-wallet-bunker."
fi

echo
echo "== Siguientes pasos =="
echo "1. Define una contraseña de login para $APP_USER: passwd $APP_USER"
echo "2. Edita $DATA_DIR/bunker.conf (nodo, red, TLS)."
echo "3. Verifica el volumen con: cryptsetup status / lsblk"
echo "4. Usa solo una VT de texto; no ejecutes la TUI en X11/Wayland."
echo "5. Si no instalaste AppArmor, exporta BUNKER_ALLOW_UNCONFINED=1 antes de lanzar."
echo "6. Para el aislamiento real same-UID usa una VM dedicada o firma offline (docs)."
