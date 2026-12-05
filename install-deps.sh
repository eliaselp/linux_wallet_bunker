#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Elías Eduardo Liranza Pérez (eliaselp)
#
# Instalador idempotente de dependencias de Linux Wallet Bunker.
#
# - Si ya existe monero-wallet-rpc funcional, no hace nada.
# - Como root: instala qrencode/openssl con apt y Monero CLI oficial en /opt.
# - Sin root: instala Monero CLI oficial en ~/.local/opt y crea symlinks en
#   ~/.local/bin. No usa sudo.
# - Reutiliza el archivo descargado si ya está íntegro.
#
# Uso:
#   ./install-deps.sh                 # auto (root o usuario)
#   ./install-deps.sh --check         # solo verifica
#   ./install-deps.sh --user          # fuerza instalación local
#   ./install-deps.sh --system        # fuerza instalación root
#   ./install-deps.sh --force         # reinstala Monero CLI
#   ./install-deps.sh --archive FILE  # usa un tarball ya descargado
#   ./install-deps.sh --from-apt      # Ubuntu/Debian: paquete monero local (sin root)
#   ./install-deps.sh --no-path       # no toca ~/.profile
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_NAME="linux-wallet-bunker"
MONERO_URL="https://downloads.getmonero.org/cli/linux64"

CHECK_ONLY=0
FORCE=0
MODE="auto"
ARCHIVE_OVERRIDE=""
FROM_APT=0
UPDATE_PATH=1

usage() {
  sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK_ONLY=1; shift ;;
    --force) FORCE=1; shift ;;
    --user) MODE="user"; shift ;;
    --system) MODE="system"; shift ;;
    --archive)
      ARCHIVE_OVERRIDE="${2:-}"; shift 2 ;;
    --from-apt) FROM_APT=1; shift ;;
    --no-path) UPDATE_PATH=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Opción desconocida: $1" >&2; usage >&2; exit 2 ;;
  esac
done

log()  { printf '[install] %s\n' "$*"; }
warn() { printf '[install] AVISO: %s\n' "$*" >&2; }
die()  { printf '[install] ERROR: %s\n' "$*" >&2; exit 1; }

if [[ -z "${HOME:-}" ]]; then
  HOME="$(getent passwd "$(id -u)" | cut -d: -f6)"
fi
IS_ROOT=0
if [[ "$(id -u)" -eq 0 ]]; then IS_ROOT=1; fi
if [[ "$MODE" == "auto" ]]; then
  if [[ "$IS_ROOT" -eq 1 ]]; then MODE="system"; else MODE="user"; fi
fi
if [[ "$MODE" == "system" && "$IS_ROOT" -ne 1 ]]; then
  die "--system requiere root"
fi

if [[ "$MODE" == "system" ]]; then
  PREFIX="/opt/${PROJECT_NAME}-monero"
  BIN_DIR="/usr/local/bin"
  CACHE_DIR="/var/cache/${PROJECT_NAME}"
else
  PREFIX="${HOME}/.local/opt/${PROJECT_NAME}-monero"
  BIN_DIR="${HOME}/.local/bin"
  CACHE_DIR="${HOME}/.cache/${PROJECT_NAME}"
fi
mkdir -p "$CACHE_DIR" "$BIN_DIR"
if [[ "$MODE" == "system" ]]; then
  chmod 0755 "$CACHE_DIR" "$BIN_DIR" 2>/dev/null || true
else
  chmod 0700 "$CACHE_DIR" 2>/dev/null || true
  chmod 0755 "$BIN_DIR" 2>/dev/null || true
fi

have() { command -v "$1" >/dev/null 2>&1; }

apt_install() {
  local packages=("$@")
  if [[ "$IS_ROOT" -eq 1 ]] && have apt-get; then
    log "apt-get install ${packages[*]}"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}"
    return 0
  fi
  return 1
}

ensure_required_cmd() {
  local cmd="$1" package="${2:-$1}"
  if have "$cmd"; then
    return 0
  fi
  if apt_install "$package"; then
    have "$cmd" || die "No se pudo instalar $package"
    return 0
  fi
  die "Falta '$cmd'. Instálalo con: sudo apt install $package"
}

ensure_optional_cmd() {
  local cmd="$1" package="${2:-$1}"
  if have "$cmd"; then return 0; fi
  if apt_install "$package"; then return 0; fi
  warn "Falta '$cmd' (opcional). Instálalo con: sudo apt install $package"
  return 1
}

monero_ok() {
  local binary="$1"
  [[ -x "$binary" ]] || return 1
  "$binary" --version >/dev/null 2>&1
}

find_existing_monero() {
  local candidate
  for candidate in \
    "${BUNKER_RPC_BINARY:-}" \
    "$(command -v monero-wallet-rpc 2>/dev/null || true)" \
    "$BIN_DIR/monero-wallet-rpc" \
    "$PREFIX/monero-wallet-rpc" \
    "$SCRIPT_DIR/bin/monero-wallet-rpc"
  do
    [[ -n "$candidate" && -x "$candidate" ]] || continue
    if monero_ok "$candidate"; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

link_monero_bins() {
  local source_dir="$1"
  local name
  for name in monero-wallet-rpc monero-wallet-cli monerod; do
    if [[ -x "$source_dir/$name" ]]; then
      ln -sfn "$source_dir/$name" "$BIN_DIR/$name"
    fi
  done
}

ensure_user_path() {
  [[ "$MODE" == "user" ]] || return 0
  [[ "$UPDATE_PATH" -eq 1 ]] || return 0
  if [[ ":$PATH:" == *":$BIN_DIR:"* ]]; then
    return 0
  fi
  local profile="${HOME}/.profile"
  local marker="# >>> ${PROJECT_NAME} PATH >>>"
  local end_marker="# <<< ${PROJECT_NAME} PATH <<<"
  if [[ -f "$profile" ]] && grep -Fq "$marker" "$profile"; then
    return 0
  fi
  {
    printf '\n%s\n' "$marker"
    printf 'case ":$PATH:" in *":%s:"*) ;; *) export PATH="%s:$PATH" ;; esac\n' "$BIN_DIR" "$BIN_DIR"
    printf '%s\n' "$end_marker"
  } >> "$profile"
  log "Añadido $BIN_DIR a $profile (abre una shell nueva o exporta PATH)."
}

print_check() {
  local monero_path="${1:-}"
  echo "Python:  $(python3 --version 2>&1 || echo FALTA)"
  echo "OpenSSL: $(openssl version 2>&1 || echo FALTA)"
  echo "qrencode: $(qrencode --version 2>&1 | head -1 || echo 'FALTA (opcional)')"
  if [[ -n "$monero_path" ]]; then
    echo "Monero:  $("$monero_path" --version 2>&1 | head -1) ($monero_path)"
  else
    echo "Monero:  FALTA monero-wallet-rpc"
  fi
  echo "Modo:    $MODE (prefix: $PREFIX)"
}

ensure_required_cmd python3 python3
ensure_required_cmd tar tar
ensure_required_cmd bzip2 bzip2
ensure_required_cmd curl curl
ensure_required_cmd openssl openssl
ensure_optional_cmd qrencode qrencode || true

EXISTING_MONERO="$(find_existing_monero || true)"
if [[ -n "$EXISTING_MONERO" && "$FORCE" -ne 1 ]]; then
  log "monero-wallet-rpc ya funciona: $EXISTING_MONERO"
  print_check "$EXISTING_MONERO"
  if [[ "$UPDATE_PATH" -eq 1 ]]; then ensure_user_path; fi
  exit 0
fi

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  print_check "$EXISTING_MONERO"
  [[ -n "$EXISTING_MONERO" ]] || exit 1
  exit 0
fi

install_from_apt() {
  command -v apt-get >/dev/null 2>&1 || die "apt-get no está disponible"
  command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb no está disponible"
  local packages=(
    monero
    libboost-chrono1.74.0
    libboost-program-options1.74.0
    libboost-filesystem1.74.0
    libhidapi-libusb0
    librandomx0
    libunbound8
    libnorm1
    libpgm-5.3-0
    libsodium23
    libzmq5
    libunwind8
  )
  local apt_dir="${BUNKER_APT_CACHE:-$CACHE_DIR/apt}"
  mkdir -p "$apt_dir"
  local pkg
  local to_download=()
  for pkg in "${packages[@]}"; do
    compgen -G "$apt_dir/${pkg}_*.deb" >/dev/null || to_download+=("$pkg")
  done
  if [[ "${#to_download[@]}" -gt 0 ]]; then
    log "apt-get download: ${to_download[*]}"
    ( cd "$apt_dir" && apt-get download "${to_download[@]}" )
  else
    log "Reutilizando paquetes .deb en $apt_dir"
  fi

  local tmp_root
  tmp_root="$(mktemp -d "$CACHE_DIR/apt-extract.XXXXXX")"
  trap 'rm -rf "$tmp_root"' RETURN
  local deb
  for deb in "$apt_dir"/*.deb; do
    [[ -f "$deb" ]] || continue
    dpkg-deb -x "$deb" "$tmp_root/root"
  done
  [[ -x "$tmp_root/root/usr/bin/monero-wallet-rpc" ]] || die "El paquete monero no contiene monero-wallet-rpc"

  log "Instalando paquete de distro en $PREFIX"
  rm -rf "${PREFIX}.new"
  mkdir -p "${PREFIX}.new"
  cp -a "$tmp_root/root/usr" "${PREFIX}.new/"
  rm -rf "$PREFIX"
  mv "${PREFIX}.new" "$PREFIX"
  chmod 0755 "$PREFIX" 2>/dev/null || true

  local name
  for name in monero-wallet-rpc monero-wallet-cli monerod; do
    if [[ -x "$PREFIX/usr/bin/$name" ]]; then
      cat > "$PREFIX/$name" <<EOF
#!/bin/sh
SELF=\$(readlink -f -- "\$0" 2>/dev/null || printf '%s' "\$0")
HERE=\$(CDPATH= cd -- "\$(dirname -- "\$SELF")" && pwd)
export LD_LIBRARY_PATH="\$HERE/usr/lib/x86_64-linux-gnu:\$HERE/usr/lib\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
exec "\$HERE/usr/bin/$name" "\$@"
EOF
      chmod 0755 "$PREFIX/$name"
    fi
  done
  link_monero_bins "$PREFIX"
  ensure_user_path
  monero_ok "$PREFIX/monero-wallet-rpc" || {
    ldd "$PREFIX/usr/bin/monero-wallet-rpc" 2>/dev/null | grep -i 'not found' || true
    die "El binario de distro no puede ejecutarse; faltan bibliotecas."
  }
  warn "Se instaló el paquete de distro de Monero (puede ser antiguo)."
  warn "Para mainnet usa la última versión oficial verificada cuando tengas red."
  log "Instalado: $("$PREFIX/monero-wallet-rpc" --version | head -1)"
  print_check "$PREFIX/monero-wallet-rpc"
  log "Listo. Prueba: cd \"$SCRIPT_DIR\" && ./bunker.py --allow-unencrypted"
}

if [[ "$FROM_APT" -eq 1 ]]; then
  install_from_apt
  exit 0
fi

ARCHIVE="$CACHE_DIR/monero-linux-x64.tar.bz2"
if [[ "$FORCE" -eq 1 && -z "$ARCHIVE_OVERRIDE" ]]; then
  log "--force: se ignorará el archivo cacheado y se descargará de nuevo."
  rm -f "$ARCHIVE"
fi
if [[ -n "$ARCHIVE_OVERRIDE" ]]; then
  [[ -f "$ARCHIVE_OVERRIDE" ]] || die "No existe el archivo: $ARCHIVE_OVERRIDE"
  ARCHIVE="$ARCHIVE_OVERRIDE"
else
  if [[ -s "$ARCHIVE" ]]; then
    if tar -tjf "$ARCHIVE" >/dev/null 2>&1; then
      log "Reutilizando archivo ya descargado: $ARCHIVE"
    else
      warn "El archivo descargado está corrupto; se vuelve a descargar."
      rm -f "$ARCHIVE"
    fi
  fi
  if [[ ! -s "$ARCHIVE" ]]; then
    PART="${ARCHIVE}.part"
    log "Descargando Monero CLI oficial desde $MONERO_URL"
    if ! curl -fL --retry 5 --retry-delay 3 --continue-at - -o "$PART" "$MONERO_URL"; then
      warn "Falló la descarga; se intenta de nuevo desde cero."
      rm -f "$PART"
      curl -fL --retry 5 --retry-delay 3 -o "$PART" "$MONERO_URL" || die "No se pudo descargar Monero CLI"
    fi
    mv "$PART" "$ARCHIVE"
  fi
fi

log "Verificando archivo..."
tar -tjf "$ARCHIVE" >/dev/null 2>&1 || die "El tarball no es válido: $ARCHIVE"

TMP_DIR="$(mktemp -d "$CACHE_DIR/extract.XXXXXX")"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT
log "Extrayendo..."
tar -xjf "$ARCHIVE" -C "$TMP_DIR"
SRC_DIR="$(find "$TMP_DIR" -maxdepth 3 -type f -name monero-wallet-rpc -printf '%h\n' | head -1)"
[[ -n "$SRC_DIR" && -x "$SRC_DIR/monero-wallet-rpc" ]] || die "No se encontró monero-wallet-rpc en el tarball"
if ! "$SRC_DIR/monero-wallet-rpc" --version >/dev/null 2>&1; then
  warn "El binario descargado no puede ejecutarse; faltan bibliotecas del sistema."
  ldd "$SRC_DIR/monero-wallet-rpc" 2>/dev/null | grep -i 'not found' || true
  die "Instala las bibliotecas faltantes (por ejemplo: sudo apt install libboost-chrono1.74.0 libboost-program-options1.74.0 libboost-filesystem1.74.0 librandomx0) y vuelve a ejecutar."
fi

if [[ -d "$PREFIX" && "$FORCE" -ne 1 ]]; then
  log "Directorio ya existente; se reutiliza: $PREFIX"
else
  log "Instalando Monero CLI en $PREFIX"
  rm -rf "${PREFIX}.new"
  cp -a "$SRC_DIR" "${PREFIX}.new"
  rm -rf "$PREFIX"
  mv "${PREFIX}.new" "$PREFIX"
fi
chmod 0755 "$PREFIX" 2>/dev/null || true
link_monero_bins "$PREFIX"
ensure_user_path

INSTALLED="$PREFIX/monero-wallet-rpc"
monero_ok "$INSTALLED" || die "La instalación no pasó la verificación --version"
log "Instalado: $("$INSTALLED" --version | head -1)"
log "Symlinks: $BIN_DIR/monero-wallet-rpc"
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
  log "PATH actual no incluye $BIN_DIR; usa una shell nueva o: export PATH=\"$BIN_DIR:\$PATH\""
fi
print_check "$INSTALLED"
log "Listo. Prueba: cd \"$SCRIPT_DIR\" && ./bunker.py --allow-unencrypted"
