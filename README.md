# Linux Wallet Bunker

**Gestor de wallets de Monero por consola para vivir dentro de un volumen cifrado.**

`linux_wallet_bunker` es una TUI pequeña y auditable (Python 3, sin dependencias
externas de Python) que organiza varias wallets de Monero en carpetas dentro de
un volumen LUKS/VeraCrypt. La interfaz es el script; el motor es
`monero-wallet-rpc`, el binario oficial del paquete Monero CLI.

> **Estado: alpha (v0.1.0).** No está auditado. Pruébalo primero en `stagenet`
> y con cantidades pequeñas. Lee [docs/SECURITY.md](docs/SECURITY.md) antes de
> usarlo con fondos reales.

---

## Qué hace

- Lista las wallets disponibles en `data/` (una carpeta por wallet).
- Crea wallets nuevas y muestra la semilla **una sola vez**, pidiendo confirmar
  tres palabras al azar.
- Abre una wallet pidiendo la contraseña y muestra saldo, saldo disponible y
  altura de la cadena.
- **Recibir**: muestra la dirección pública y un QR `monero:<dirección>`.
- **Enviar**: pide dirección, monto y prioridad; muestra un resumen y exige
  escribir `ENVIAR` antes de firmar y transmitir.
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
| Enviar | `transfer` |
| Cerrar | `close_wallet` |

La contraseña **no se pasa por `argv` ni se escribe en disco**: se envía al RPC
local, que escucha solo en `127.0.0.1`, en un puerto aleatorio y con
autenticación HTTP Digest de credenciales aleatorias. El archivo de
configuración del RPC se crea en `/dev/shm`, se pasa al hijo por un fd heredado
y se desvincula antes de esperar el arranque. Esto es más fuerte que un
`--password-file` temporal.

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
- Un volumen cifrado (LUKS, VeraCrypt, gocryptfs, CryFS, etc.). El script
  avisa y pide confirmación si detecta que `data/` no está cifrado.

### Instalar dependencias del sistema

```bash
sudo apt update
sudo apt install qrencode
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
   hayas respaldado la semilla: haz además una restauración de prueba.
6. Al abrir una wallet, pide la contraseña (3 intentos).
7. El menú de la wallet muestra siempre saldo y saldo disponible:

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
  4) Cerrar wallet y volver
```

### Recibir

Muestra la dirección completa y el QR. El QR necesita unas **118 columnas** de
terminal porque `qrencode` usa dos celdas por módulo; si la ventana es más
estrecha, se muestra solo la dirección (válida para copiar).

### Enviar

Pide dirección o URI `monero:...` (soporta `tx_amount` como valor por defecto y
**rechaza** `tx_payment_id` para no enviar un pago incompleto), monto con hasta
12 decimales (usa punto, no coma) y prioridad:

- `1` baja (más barata, puede tardar)
- `2` normal (recomendada)
- `3` alta (más rápida, comisión mayor)

Luego muestra destino, monto, saldo y advierte que la operación es irreversible.
Solo transmite si escribes exactamente `ENVIAR`.

### Offline

```bash
./bunker.py --data-dir /media/bunker/data --offline --no-refresh
```

`--offline` no conecta a ningún nodo. Puedes ver dirección y saldo en caché,
pero **el envío está bloqueado** en la interfaz. Útil para una máquina
air-gapped que solo recibe.

## Estructura de datos

```
data/
├── bunker.conf                 # opcional, sin secretos
├── .bunker.lock                # bloqueo entre instancias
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
proyecto. `meta.json` contiene nombre, red, fecha y un booleano
`seed_confirmed` (si es `false`, la interfaz bloquea los envíos).

## Configuración

Copia `bunker.conf.example` a `<data-dir>/bunker.conf`:

```ini
[bunker]
network = mainnet
daemon_address = 127.0.0.1:18081
trusted_daemon = false
refresh_timeout = 120
startup_timeout = 120
monero_wallet_rpc = monero-wallet-rpc
qrencode = qrencode
```

También puedes usar variables de entorno:

- `BUNKER_DATA_DIR`, `BUNKER_CONFIG`
- `BUNKER_NETWORK`, `BUNKER_DAEMON_ADDRESS`
- `BUNKER_OFFLINE`, `BUNKER_NO_REFRESH`, `BUNKER_INIT_DATA_DIR`
- `BUNKER_TRUSTED_DAEMON`, `BUNKER_ALLOW_UNENCRYPTED`
- `BUNKER_REFRESH_TIMEOUT`, `BUNKER_STARTUP_TIMEOUT`
- `BUNKER_RPC_BINARY`, `BUNKER_QRENCODE`

### Redes de prueba

```bash
./bunker.py --data-dir /media/bunker/data --network stagenet \
  --daemon-address 127.0.0.1:38081
```

`stagenet` es la forma recomendada de probar el flujo completo antes de usar
XMR reales. También existe `testnet` (puerto 28081).

## Seguridad

Resumen; el detalle está en [docs/SECURITY.md](docs/SECURITY.md):

- Detección de dm-crypt real (LUKS/VeraCrypt) vía `/proc/self/mountinfo` y
  `/sys/dev/block/*/dm/uuid`; LVM sin cifrar ya **no** se confunde con LUKS.
- Data-dir existente, propiedad del usuario y modo `0700`; no se crean
  mountpoints accidentales.
- Contraseña de wallet solo en memoria; nunca en `argv`, logs ni archivos.
- RPC local con Digest, puerto aleatorio, credenciales aleatorias y sin IPv6.
- Configuración del RPC en `/dev/shm` (sin fallback a `/tmp`), pasada por fd
  heredado y desvinculada antes de esperar el arranque.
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
no hay aislamiento real entre procesos del mismo UID. El RPC usa HTTP plano en
loopback (Digest solo autentica, no cifra), así que un proceso con
`CAP_NET_RAW` podría capturar la contraseña o la semilla. Para un bunker serio,
usa un usuario/VM dedicado para esta tarea y no ejecutes procesos no confiables
en la misma sesión.

No uses esto con fondos que no puedas permitirte perder sin haber revisado el
código y el modelo de amenaza.

## Restaurar una wallet

Si pierdes el volumen, la semilla es la wallet. Puedes restaurar con el CLI
oficial:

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
correcta ni que esté bien respaldada.

## Limitaciones / roadmap

- [ ] Restaurar wallet desde la TUI (hoy se usa `monero-wallet-cli`).
- [ ] Historial de transacciones (`get_transfers`).
- [ ] Subdirecciones y etiquetas.
- [ ] Cambio de contraseña de wallet (`change_wallet_password`).
- [ ] Integración con hardware wallets (Ledger/Trezor).
- [ ] Empaquetado y pruebas en más distros.
- [ ] Auditoría externa.

## Desarrollo

```bash
python3 -m py_compile bunker.py
python3 -m unittest discover -s tests -v
```

Los tests unitarios no necesitan Monero. Para una prueba de integración real,
usa una wallet de `stagenet` y `--allow-unencrypted` solo en un directorio
temporal de pruebas.

## Licencia

Pendiente de definir por el autor. Si quieres publicarlo como open source,
elige una licencia (MIT, Apache-2.0, GPL-3.0, AGPL-3.0) y añade el archivo
`LICENSE` correspondiente.

---

Hecho con cuidado para un caso de uso concreto: **pocas wallets, un volumen
cifrado, una terminal y nada de teléfono**.
