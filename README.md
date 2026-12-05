# Linux Wallet Bunker

**Gestor de wallets de Monero por consola para vivir dentro de un volumen cifrado.**

`linux_wallet_bunker` es una TUI pequeña y auditable (Python 3, sin dependencias
externas de Python) que organiza varias wallets de Monero en carpetas dentro de
un volumen LUKS/VeraCrypt. La interfaz es el script; el motor es
`monero-wallet-rpc`, el binario oficial del paquete Monero CLI.

> **Estado: alpha (v0.7.0).** No está auditado. Pruébalo primero en `stagenet`
> y con cantidades pequeñas. Lee [docs/SECURITY.md](docs/SECURITY.md) antes de
> usarlo con fondos reales. Cambios: [CHANGELOG.md](CHANGELOG.md).

---

## Qué hace

- Lista las wallets disponibles en `data/` (una carpeta por wallet).
- Crea wallets nuevas y muestra la semilla **una sola vez**, pidiendo confirmar
  tres palabras al azar.
- **Restaura wallets desde la semilla** sin salir de la TUI (altura e idioma
  configurables).
- **Watch-only + firma offline**: crea una wallet solo con view key en la
  máquina online, prepara transacciones sin firmar, fírmalas en una máquina
  air-gapped y transmite el archivo firmado. Ver
  [docs/OFFLINE-SIGNING.md](docs/OFFLINE-SIGNING.md).
- **Despliegue dedicado** con usuario, VT de texto y AppArmor en
  [deploy/README.md](deploy/README.md).
- Abre una wallet pidiendo la contraseña y muestra saldo, saldo disponible y
  altura de la cadena.
- **Recibir**: muestra la dirección pública y un QR `monero:<dirección>`.
- **Enviar**: valida la dirección contra el RPC, acepta URIs `monero:` con
  `tx_amount` y `tx_payment_id`, muestra una comisión estimada y exige escribir
  `ENVIAR` antes de firmar y transmitir.
- **Historial**: `get_transfers` con entradas, salidas, pendientes, pool y
  fallidas; útil para verificar un envío tras un timeout.
- **Bloqueo por inactividad** configurable: cierra la wallet y pide la
  contraseña otra vez.
- **Interfaz interactiva**: menús tipo GUI en la terminal con flechas, Enter,
  atajos de teclado y **clic de ratón** (SGR mouse), con pantalla alternativa y
  selección resaltada.
- Redibuja la interfaz después de cada acción.
- Funciona en modo `--offline` para consultar direcciones/saldo en caché sin
  conectar a ningún nodo.

## Por qué `monero-wallet-rpc` y no `monero-wallet-cli`

La idea original era usar `monero-wallet-cli --command ... --password-file`.
Es viable, pero al probarla contra el binario real aparecieron estos problemas:

1. `monero-wallet-cli` devuelve **código de salida 0 incluso cuando falla**
   (por ejemplo, contraseña incorrecta). Habría que parsear texto humano.
2. El comando `seed` **vuelve a pedir la contraseña** aunque la wallet ya esté
   abierta, así que capturar la semilla desde la salida de creación es frágil.
3. Cada operación obliga a descifrar y volver a abrir la wallet.
4. `--command` ejecuta un solo comando y sale; para "saldo actual" hay que
   encadenar procesos y lidiar con la caché.

`monero-wallet-rpc` es parte del mismo paquete oficial y ofrece JSON estructurado:

| Operación | Método RPC |
|---|---|
| Autenticar/abrir wallet | `open_wallet` |
| Crear wallet | `create_wallet` |
| Semilla mnemónica | `query_key` (`key_type=mnemonic`) |
| Dirección | `get_address` |
| Saldo | `get_balance` |
| Sincronizar | `refresh` |
| Restaurar | `restore_deterministic_wallet` |
| Validar dirección | `validate_address` |
| Historial | `get_transfers` |
| Estimar tamaño/fee | `estimate_tx_size_and_weight` + `get_fee_estimate` del nodo |
| Enviar | `transfer` |
| Cerrar | `close_wallet` |

La contraseña **no se pasa por `argv` ni se escribe en disco**: se envía al RPC
local, que escucha solo en `127.0.0.1`, en un puerto aleatorio, con TLS de
certificado efímero (pinning SHA-256) y autenticación HTTP Digest de
credenciales aleatorias. El archivo de configuración y el certificado del RPC
se crean en `/dev/shm`, se pasan/leen y se desvinculan antes de esperar el
arranque. Esto es más fuerte que un `--password-file` temporal.

La wallet sigue teniendo que descifrarse en memoria para operar. Eso es
inevitable con cualquier motor Monero: no existe un modo de consultar saldo o
firmar sin descifrar las claves. La diferencia es que aquí la ventana de
exposición se controla y se documenta.

## Requisitos

- Linux (probado en Ubuntu 22.04).
- Python **3.9+** (sólo biblioteca estándar).
- `monero-wallet-rpc` del paquete oficial **Monero CLI**. Probado contra
  0.17.2.0; usa la última 0.18.x disponible.
- `qrencode` (opcional, para el QR).
- `openssl` (para el TLS efímero del RPC local).
- Un volumen cifrado (LUKS, VeraCrypt, gocryptfs, CryFS, etc.). El script
  avisa y pide confirmación si detecta que `data/` no está cifrado.

### Instalación automática e idempotente

```bash
./bunker.py --install-deps
```

El instalador:

- detecta si `monero-wallet-rpc`, `openssl` y `qrencode` ya funcionan y no
  reinstala nada;
- como root, instala dependencias del sistema y Monero CLI oficial en `/opt`;
- sin root, descarga Monero CLI oficial en `~/.local/opt` y crea symlinks en
  `~/.local/bin` (sin usar `sudo`);
- reutiliza el tarball/debs ya descargados y no duplica líneas de `PATH`.

Para desarrollo, el `data/` del repo está en ext4 y el aviso de volumen no
cifrado es esperado; usa `--allow-unencrypted` **solo** con datos de prueba:

```bash
./bunker.py --allow-unencrypted
```

Si la descarga oficial va lenta, el instalador tiene un modo reproducible con
el paquete de Ubuntu/Debian (puede ser una versión antigua de Monero):

```bash
./bunker.py --install-deps --from-apt
```

Verifica siempre la firma/hash del binario oficial antes de usarlo con fondos
reales.

Para deshacer **solo** lo que instaló el bootstrap de dependencias:

```bash
./uninstall.sh                 # usuario actual
sudo ./uninstall.sh --system   # si se instaló en /opt y /usr/local
./uninstall.sh --dry-run       # muestra qué haría
./uninstall.sh --purge-cache   # borra también la caché de descargas
```

No borra wallets, `data/`, ni `qrencode`/`openssl` del sistema.

### Instalar dependencias del sistema

```bash
sudo apt update
sudo apt install qrencode openssl
```

Descarga Monero CLI **solo desde el sitio oficial** y verifica la firma GPG y
los hashes antes de ejecutarlo:

<https://www.getmonero.org/downloads/>

```bash
# Ejemplo (ajusta la versión y el archivo descargado)
gpg --verify monero-x86_64-linux-gnu-v0.18.5.4.tar.bz2.sig
sha256sum -c monero-x86_64-linux-gnu-v0.18.5.4.tar.bz2.sha256
tar -xjf monero-x86_64-linux-gnu-v0.18.5.4.tar.bz2
export PATH="$PWD/monero-x86_64-linux-gnu-v0.18.5.4:$PATH"
monero-wallet-rpc --version
```

## Montar el volumen cifrado (LUKS)

> Reemplaza `/dev/sdX` por el dispositivo correcto. Esto **borra** el contenido
> del dispositivo.

```bash
sudo cryptsetup luksFormat /dev/sdX
sudo cryptsetup open /dev/sdX bunker
sudo mkfs.ext4 /dev/mapper/bunker
sudo mkdir -p /media/bunker
sudo mount /dev/mapper/bunker /media/bunker
sudo chown "$USER":"$USER" /media/bunker
mkdir -p /media/bunker/data
chmod 700 /media/bunker/data
```

Para VeraCrypt, monta el contenedor con la interfaz de VeraCrypt y usa su punto
de montaje como `--data-dir`.

## Uso

```bash
git clone git@github.com:eliaselp/linux_wallet_bunker.git
cd linux_wallet_bunker

./bunker.py --install-deps

# Configuración opcional
cp bunker.conf.example /media/bunker/data/bunker.conf
$EDITOR /media/bunker/data/bunker.conf

./bunker.py --data-dir /media/bunker/data

# Si el data-dir no existe todavía (volumen ya montado):
./bunker.py --data-dir /media/bunker/data --init-data-dir
```

Al arrancar:

1. El script comprueba `/proc/self/mountinfo` y el uuid de device-mapper para
   detectar dm-crypt real (no se fía de que exista `/dev/mapper`). Si no lo
   detecta, avisa y exige confirmación. **Verifica tú mismo** con
   `cryptsetup status` / `lsblk` antes de usar fondos.
2. Exige que el data-dir exista, sea tuyo y tenga permisos `0700`. Si no existe,
   usa `--init-data-dir` **solo después** de montar el volumen.
3. Muestra las wallets encontradas.
4. `n` crea una wallet nueva; pide nombre y contraseña (mínimo 12 caracteres).
5. Al crearla, muestra las 25 palabras y pide confirmar tres al azar con la
   pantalla ya limpia. Esto es una comprobación básica, **no** una prueba de que
   hayas respaldado la semilla: usa `i` para restaurar en una wallet de prueba.
6. `i` restaura una wallet desde una semilla (25/13 palabras); pide nombre,
   contraseña, idioma y altura.
7. `w` crea una wallet **watch-only** con dirección + clave de vista, para el
   flujo online/offline.
8. Al abrir una wallet, pide la contraseña (3 intentos).
9. El menú de la wallet muestra siempre saldo y saldo disponible:

```
  Wallet     : wallet_ahorro
  Red        : mainnet
  Nodo       : 127.0.0.1:18081
  Dirección  : 44SveabkuBE669...
  Saldo      : 0.25 XMR
  Disponible : 0.20 XMR
  Altura     : 3210987
  Actualizado: 12:34:56

  1) Recibir (dirección + QR)
  2) Enviar XMR
  3) Actualizar saldo
  4) Historial de transacciones
  f) Firmar transacción desde archivo
  u) Enviar transacción firmada
  5) Cerrar wallet y volver
```

### Interfaz interactiva

Los menús se dibujan en una pantalla alternativa con una caja Unicode y la
opción seleccionada resaltada:

- `↑` / `↓` o `k` / `j`: mover.
- `Enter`: seleccionar.
- `Home` / `End` / `PageUp` / `PageDown`: saltar.
- `1`…`9`, `n`, `i`, `w`, `r`, `f`, `u`, `5`: atajos directos.
- **Ratón**: clic izquierdo sobre una opción para seleccionarla/activarla;
  rueda para mover.
- `q` o `Esc`: salir/cerrar.
- `Esc` en cualquier formulario o pausa: cancela la operación y vuelve a la
  pantalla anterior (menú de sesión o menú de wallets). En el menú principal,
  `Esc` cierra la aplicación.

La limpieza de pantalla usa el comando **`clear`** (con fallback ANSI si no
está disponible), en lugar de imprimir saltos de línea. Los formularios que
reciben datos sensibles (contraseña, semilla, dirección, monto) siguen siendo
entrada de texto; la confirmación de envío sigue exigiendo escribir `ENVIAR`
como control de seguridad. Si la terminal no es interactiva, se usa el modo
numerado de respaldo.

### Recibir

Muestra la dirección completa y el QR. El QR necesita unas **118 columnas** de
terminal porque `qrencode` usa dos celdas por módulo; si la ventana es más
estrecha, se muestra solo la dirección (válida para copiar).

### Enviar

Pide dirección o URI `monero:...` (soporta `tx_amount` como valor por defecto y
`tx_payment_id` de 16 hex; rechaza parámetros que no entiende), valida la
dirección y la red contra el RPC, pide monto con hasta 12 decimales (usa punto,
no coma) y prioridad:

- `1` baja (más barata, puede tardar)
- `2` normal (recomendada)
- `3` alta (más rápida, comisión mayor)

Luego muestra destino, monto, saldo, **comisión estimada** y total aproximado;
advierte que la operación es irreversible. Solo transmite si escribes
exactamente `ENVIAR`. Después muestra el `txid` y la comisión real.

### Historial

La opción `4` consulta `get_transfers` y muestra entradas, salidas, pendientes,
pool y fallidas con monto, fee, confirmaciones, altura, fecha y txid. Si un
envío quedó en timeout, revisa **POOL/PEND** aquí antes de reintentar.

### Bloqueo por inactividad

`idle_timeout` (por defecto 300 s) cierra la wallet y vuelve al menú si no hay
actividad; para seguir hay que introducir la contraseña de nuevo. `0` lo
desactiva. También puedes cerrar manualmente con la opción `5`.

### Offline

```bash
./bunker.py --data-dir /media/bunker/data --offline --no-refresh
```

`--offline` no conecta a ningún nodo. Puedes ver dirección y saldo en caché,
pero **el envío está bloqueado** en la interfaz. Útil para una máquina
air-gapped que solo recibe o para firmar transacciones.

### Watch-only y firma offline

Para que un proceso hostil en la máquina online no pueda firmar:

1. En la máquina online crea una wallet `w) watch-only` con la dirección y la
   view key de tu wallet de gasto.
2. En la watch-only, `2) Preparar envío (sin firmar)` genera
   `data/outbox/unsigned_*.json`.
3. Lleva el archivo por USB a la máquina air-gapped, abre la wallet con clave
   de gasto y usa `f) Firmar transacción desde archivo`.
4. La máquina offline llama a `describe_transfer` y muestra destino, monto,
   fee y cambio reales antes de pedir `FIRMAR`.
5. Devuelve `signed_*.json` a la online y usa `u) Enviar transacción firmada`.

Detalle completo, formato de archivos y límites:
[docs/OFFLINE-SIGNING.md](docs/OFFLINE-SIGNING.md).

## Estructura de datos

```
data/
├── bunker.conf                 # opcional, sin secretos
├── .bunker.lock                # bloqueo entre instancias
├── outbox/                     # unsigned_*.json / signed_*.json
├── wallet_ahorro/
│   ├── wallet_ahorro           # cache de la wallet (Monero)
│   ├── wallet_ahorro.keys      # claves cifradas (Monero)
│   └── meta.json               # red, fecha y seed_confirmed
└── wallet_gastos/
    ├── wallet_gastos
    ├── wallet_gastos.keys
    └── meta.json
```

La semilla **no** se guarda en `meta.json` ni en ningún otro archivo del
proyecto. `meta.json` contiene nombre, red, fecha, `seed_confirmed` y
`watch_only` (si `seed_confirmed` es `false`, la interfaz bloquea los envíos).

## Configuración

Copia `bunker.conf.example` a `<data-dir>/bunker.conf`:

```ini
[bunker]
network = mainnet
daemon_address = 127.0.0.1:18081
daemon_ssl = autodetect
# daemon_ssl_ca = /ruta/a/ca.pem
# daemon_ssl_fingerprints = AA:BB:CC:...
# daemon_login = usuario:password
# proxy = socks5://127.0.0.1:9050
trusted_daemon = false
refresh_timeout = 120
startup_timeout = 120
idle_timeout = 300
rpc_tls = true
monero_wallet_rpc = monero-wallet-rpc
qrencode = qrencode
openssl = openssl
```

También puedes usar variables de entorno:

- `BUNKER_DATA_DIR`, `BUNKER_CONFIG`
- `BUNKER_NETWORK`, `BUNKER_DAEMON_ADDRESS`
- `BUNKER_OFFLINE`, `BUNKER_NO_REFRESH`, `BUNKER_INIT_DATA_DIR`
- `BUNKER_TRUSTED_DAEMON`, `BUNKER_ALLOW_UNENCRYPTED`
- `BUNKER_REFRESH_TIMEOUT`, `BUNKER_STARTUP_TIMEOUT`, `BUNKER_IDLE_TIMEOUT`
- `BUNKER_RPC_TLS`, `BUNKER_OPENSSL`
- `BUNKER_DAEMON_SSL`, `BUNKER_DAEMON_CA`, `BUNKER_DAEMON_FINGERPRINTS`
- `BUNKER_DAEMON_LOGIN`, `BUNKER_PROXY`
- `BUNKER_RPC_BINARY`, `BUNKER_QRENCODE`

### Redes de prueba

```bash
./bunker.py --data-dir /media/bunker/data --network stagenet \
  --daemon-address 127.0.0.1:38081
```

`stagenet` es la forma recomendada de probar el flujo completo antes de usar
XMR reales. También existe `testnet` (puerto 28081).

### Nodo remoto, TLS y Tor

- `daemon_ssl = autodetect|enabled|disabled`.
- `daemon_ssl_ca = /ruta/ca.pem` para verificar un certificado propio.
- `daemon_ssl_fingerprints = AA:BB:...` para pinning SHA-1.
- `daemon_login = usuario:password` si el nodo exige autenticación (mejor en
  `bunker.conf` que en la línea de comandos).
- `proxy = socks5://127.0.0.1:9050` para Tor/SOCKS; útil con `.onion`.

La consulta de fee directa se omite cuando el nodo usa TLS, proxy o auth; el
resto del flujo sigue funcionando.

## Seguridad

Resumen; el detalle está en [docs/SECURITY.md](docs/SECURITY.md):

- Detección de dm-crypt real (LUKS/VeraCrypt) vía `/proc/self/mountinfo` y
  `/sys/dev/block/*/dm/uuid`; LVM sin cifrar ya **no** se confunde con LUKS.
- Data-dir existente, propiedad del usuario y modo `0700`; no se crean
  mountpoints accidentales.
- Contraseña de wallet solo en memoria; nunca en `argv`, logs ni archivos.
- RPC local con **TLS de certificado efímero + pinning SHA-256**, Digest, puerto
  aleatorio, credenciales aleatorias y sin IPv6. `--no-rpc-tls` existe solo para
  depuración y vuelve a HTTP plano.
- Configuración y certificado del RPC en `/dev/shm` (sin fallback a `/tmp`),
  pasados por fd/leídos y desvinculados antes de esperar el arranque.
- Sin `shell=True`; direcciones y montos se pasan como argumentos/JSON.
- Semilla mostrada una vez y nunca escrita a disco; `seed_confirmed` bloquea
  envíos si el quiz no se completó.
- Bloqueo de instancia (`flock` + `O_NOFOLLOW`) para evitar dos procesos sobre
  la misma wallet.
- Confirmación explícita (`ENVIAR`) antes de transmitir.
- Core dumps desactivados y proceso marcado como no volcable/ptraceable.
- La TUI exige una TTY real; no acepta `ENVIAR` ni imprime la semilla si la
  salida está redirigida.

**Límites importantes:** si el sistema operativo está comprometido (root,
malware, keylogger), la seguridad del script no ayuda. La wallet se descifra en
RAM; swap/hibernación sin cifrar, capturas de pantalla, historial del terminal o
un nodo remoto pueden filtrar información.

Además, **un proceso hostil del mismo usuario** puede leer archivos temporales
durante la ventana de arranque, inspeccionar `/proc` o hablar con el RPC local:
no hay aislamiento real entre procesos del mismo UID. Con TLS activo, un
proceso con `CAP_NET_RAW` ya no puede leer el contenido del canal; si usas
`--no-rpc-tls`, vuelve a ser HTTP plano y Digest no cifra nada.

La mitigación real es **sacar la clave de gasto de la máquina online**:
watch-only + firma offline ([docs/OFFLINE-SIGNING.md](docs/OFFLINE-SIGNING.md))
o una hardware wallet. El despliegue con usuario dedicado, VT y AppArmor
([deploy/README.md](deploy/README.md)) reduce la superficie, pero no sustituye
a una VM/air-gap si el atacante controla el mismo UID. Para un bunker serio,
usa un usuario/VM dedicado y no ejecutes procesos no confiables en la misma
sesión.

No uses esto con fondos que no puedas permitirte perder sin haber revisado el
código y el modelo de amenaza.

## Despliegue dedicado (usuario + VT + AppArmor)

Para reducir el riesgo de procesos del entorno gráfico:

```bash
sudo ./deploy/setup-dedicated-user.sh --data-dir /media/bunker/data
sudo passwd bunker
```

Después entra en una VT de texto (`Ctrl+Alt+F3`) como `bunker` y ejecuta
`linux-wallet-bunker`. El instalador copia el código a `/opt`, crea el perfil
AppArmor, configura el lanzador y, opcionalmente, auto-login en `tty3` con
`--enable-vt-autologin`.

Guía completa, verificación y límites: [deploy/README.md](deploy/README.md).

## Restaurar una wallet

Desde la TUI, en el menú de wallets elige `i) Restaurar/importar desde semilla`.
Pide nombre, contraseña nueva, la semilla (sin eco), el idioma y la altura de
restauración. Si no sabes la altura, usa `0` (escaneo completo, más lento).

También puedes usar el CLI oficial y luego copiar los archivos a
`data/wallet_recuperada/`:

```bash
monero-wallet-cli --restore-deterministic-wallet \
  --wallet-file /ruta/segura/wallet_recuperada
```

Introduce las 25 palabras, la altura de restauración (o una fecha) y una
contraseña nueva. Luego copia los archivos a `data/wallet_recuperada/` con el
mismo nombre base (`wallet_recuperada` y `wallet_recuperada.keys`) y abre la
carpeta con este script.

**Haz una restauración de prueba antes de recibir fondos reales.** El quiz de
tres palabras solo comprueba que copiaste algo; no demuestra que la semilla sea
correcta ni que esté bien respaldada. La TUI ahora también puede restaurar, así
que puedes verificar la dirección antes de usar la wallet.

## Limitaciones / roadmap

- [x] Restaurar wallet desde la TUI (`restore_deterministic_wallet`).
- [x] Historial de transacciones (`get_transfers`).
- [x] Fee estimada visible y comisión real después de firmar.
- [x] `monero:` URI con `tx_amount` y `tx_payment_id`; validación de dirección/red.
- [x] TLS efímero con pinning para el RPC local.
- [x] Bloqueo por inactividad.
- [x] Watch-only + firma offline por archivos.
- [x] Despliegue con usuario dedicado, VT de texto y AppArmor.
- [x] TLS/autenticación/proxy hacia `monerod` (nodo remoto/Tor).
- [ ] Subdirecciones y etiquetas.
- [ ] Cambio de contraseña de wallet (`change_wallet_password`).
- [ ] Integración con hardware wallets (Ledger/Trezor) — diseño en
  [docs/HARDWARE-WALLET.md](docs/HARDWARE-WALLET.md).
- [ ] Empaquetado y pruebas en más distros.
- [ ] Auditoría externa.

## Desarrollo

```bash
python3 -m py_compile bunker.py
python3 -m unittest discover -s tests -v
```

Los tests unitarios no necesitan Monero. Para una prueba de integración real
con el binario oficial (creación, apertura, TLS y restauración desde semilla):

```bash
export MONERO_WALLET_RPC=/ruta/a/monero-wallet-rpc
export LD_LIBRARY_PATH=/ruta/a/libs   # si hace falta
python3 tests/integration_monero.py
```

Usa un directorio temporal y `offline=1`; no toca wallets reales.

## Licencia

**GNU Affero General Public License v3.0, solo esa versión
(AGPL-3.0-only).**

- Puedes usar, estudiar, modificar y redistribuir el software.
- Si distribuyes el software o una versión modificada, o lo ofreces como
  servicio en red, debes mantener la licencia AGPL-3.0-only, publicar el código
  correspondiente y conservar los avisos de copyright y el archivo `NOTICE`.
- No puedes eliminar la atribución ni presentar la obra original como tuya.
- Las contribuciones al repositorio canónico requieren firmar el
  [CLA](CLA.md) para mantener la autoría del proyecto; ver
  [CONTRIBUTING.md](CONTRIBUTING.md).

Ninguna licencia de software libre puede impedir que un fork tenga autores de
sus propios cambios. Lo que sí hace esta combinación es mantener la obra
original atribuida a su autor, obligar a que los derivados sigan siendo AGPL y
reservar la autoría del repositorio canónico mediante el CLA.

Copyright (C) 2026 Elías Eduardo Liranza Pérez (GitHub: `eliaselp`).

---

Hecho con cuidado para un caso de uso concreto: **pocas wallets, un volumen
cifrado, una terminal y nada de teléfono**.
