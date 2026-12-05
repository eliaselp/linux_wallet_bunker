# Despliegue dedicado: usuario + VT + AppArmor

Este directorio contiene el despliegue recomendado para reducir el riesgo de
que un proceso del usuario normal (GUI, navegador, extensiones, etc.) lea la
semilla o interactúe con el RPC.

**Importante:** esto **no** sustituye a una VM o a la firma offline. Si un
proceso hostil corre con el mismo UID `bunker` dentro de la misma sesión, puede
seguir leyendo el terminal o `/proc`. Para el aislamiento real, usa una VM
dedicada o el flujo watch-only + firma offline.

## Qué instala

- Usuario Linux dedicado `bunker` (sin sesión gráfica).
- Copia del código en `/opt/linux_wallet_bunker`, propiedad de root y no
  escribible por `bunker`.
- `data/` en el volumen cifrado, propiedad de `bunker`, modo `0700`.
- Lanzador `/usr/local/bin/linux-wallet-bunker`.
- Perfil AppArmor `linux-wallet-bunker`, aplicado con `aa-exec`.
- Opcionalmente, auto-login en `tty3` y `.bash_profile` que lanza la TUI.
- Configuración `/etc/linux-wallet-bunker.conf` (rutas, sin secretos).

## Requisitos

- Debian/Ubuntu con systemd y AppArmor (`apparmor`, `apparmor-utils`).
- Volumen LUKS/VeraCrypt ya montado y con un directorio de datos.
- `monero-wallet-rpc`, `openssl` y `qrencode` instalados y verificados.
- Acceso root para la instalación.

## Instalación

```bash
# 1. Monta el volumen cifrado, por ejemplo en /media/bunker
sudo cryptsetup open /dev/sdX bunker
sudo mount /dev/mapper/bunker /media/bunker
sudo mkdir -p /media/bunker/data

# 2. Clona el repositorio (o usa una copia local)
git clone git@github.com:eliaselp/linux_wallet_bunker.git
cd linux_wallet_bunker

# 3. Instala el despliegue dedicado
sudo ./deploy/setup-dedicated-user.sh --data-dir /media/bunker/data

# 4. Define la contraseña de login del usuario dedicado
sudo passwd bunker
```

Si quieres auto-login en la VT (sin contraseña de sistema, solo la contraseña
de cada wallet):

```bash
sudo ./deploy/setup-dedicated-user.sh --data-dir /media/bunker/data \
  --enable-vt-autologin
```

El instalador **no** crea el volumen ni el data-dir: si no existe, falla. Esto
evita crear un mountpoint accidental en el disco raíz.

## Uso

1. Cambia a una VT de texto: `Ctrl+Alt+F3`.
2. Inicia sesión como `bunker` (o espera el auto-login).
3. Ejecuta:

```bash
linux-wallet-bunker
```

También puedes pasar opciones:

```bash
linux-wallet-bunker --network stagenet --daemon-address 127.0.0.1:38081
```

No ejecutes la TUI desde una terminal gráfica, un editor remoto, `tmux` con
otros usuarios, ni con la pantalla compartida. La VT dedicada existe para que
los procesos del usuario normal no puedan leer el PTY/X11.

## AppArmor

El perfil permite solo:

- el código en `/opt/linux_wallet_bunker`;
- el data-dir cifrado;
- `/dev/shm`, `/dev/tty`, `/dev/pts`;
- `monero-wallet-rpc`, `openssl` y `qrencode`;
- lectura de `/proc/self`, `/sys/dev/block`, `/sys/class/block` y certificados;
- red TCP local/daemon.

Todo lo demás queda denegado por defecto (incluido `/home`, `/tmp`, otros
procesos y `ptrace`).

Verifica que está cargado:

```bash
sudo aa-status | grep linux-wallet-bunker
```

Si el perfil no está cargado, el lanzador falla. Para una prueba sin AppArmor
(no recomendado):

```bash
BUNKER_ALLOW_UNCONFINED=1 linux-wallet-bunker
```

Si el data-dir no es `/media/bunker/data`, el instalador renderiza la ruta real
en el perfil. Las rutas no pueden contener `|` ni `&` (se usan en el render).

## Comandos de verificación

```bash
# Propiedad y permisos
namei -l /media/bunker/data
stat -c '%U %G %a %n' /media/bunker/data /opt/linux_wallet_bunker

# Volumen cifrado real (no solo LVM)
findmnt -T /media/bunker/data -o SOURCE,FSTYPE
sudo cryptsetup status bunker
sudo lsblk -f

# Usuario y lanzador
id bunker
sudo -u bunker linux-wallet-bunker --version

# AppArmor
sudo aa-status | grep linux-wallet-bunker
```

## Límites de este despliegue

- No protege contra root, kernel comprometido, DMA, cold boot o acceso físico.
- No protege contra un proceso hostil que ya corre como `bunker` dentro de la
  misma VT/sesión: ese proceso puede leer el PTY y `/proc`.
- AppArmor es defensa en profundidad; no es un sandbox de virtualización.
- El auto-login en tty3 deja la sesión `bunker` iniciada; usa el bloqueo por
  inactividad de la TUI y bloquea la pantalla al ausentarte.

## Siguiente nivel

Para que un proceso hostil del mismo UID no pueda robar la semilla, hay que
sacar las claves de la máquina online:

1. VM dedicada (KVM/QEMU o Qubes OS) con vault qube sin red.
2. Watch-only online + firma offline (ver [docs/OFFLINE-SIGNING.md](../docs/OFFLINE-SIGNING.md)).
3. Hardware wallet (Ledger/Trezor) con Monero.

Ese es el camino para dejar de depender de que el usuario `bunker` esté limpio.
