# Arquitectura — Linux Wallet Bunker

## Vista general

```
┌─────────────────────────────────────────────────────────────┐
│                        Usuario (TTY)                        │
│                                                             │
│  bunker.py                                                  │
│  ├─ menú de wallets                                         │
│  ├─ creación / autenticación                                │
│  ├─ recibir (dirección + QR)                                │
│  ├─ enviar (confirmación explícita)                         │
│  └─ saldo / sincronización                                  │
│                                                             │
│           HTTP JSON-RPC en 127.0.0.1:puerto_efímero         │
│           + HTTP Digest (usuario/pass aleatorios)           │
│                           │                                 │
│                           ▼                                 │
│              monero-wallet-rpc (oficial)                    │
│                           │                                 │
│                           ▼                                 │
│           data/<wallet>/<wallet> + <wallet>.keys            │
│           (cifrado Monero + volumen LUKS/VeraCrypt)         │
└─────────────────────────────────────────────────────────────┘
```

`bunker.py` no implementa criptografía de Monero. Solo orquesta el binario
oficial y presenta una interfaz. Esta separación reduce la superficie de error:
la parte crítica (claves, firma, red) queda en el código auditado de Monero.

## Componentes

### `bunker.py`

- **UI**: menús ANSI, `getpass`, spinner, colores opcionales (`NO_COLOR`).
- **Configuración**: `bunker.conf` + variables de entorno + CLI.
- **Validación**: nombres, direcciones, montos, red, daemon.
- **Cliente RPC**: `MoneroRPC`, HTTP keep-alive, Digest, timeouts.
- **Flujos**: crear, abrir, recibir, enviar, actualizar, cerrar.
- **Seguridad local**: `flock`, detección de volumen cifrado, borrado de
  configuración efímera, señales.

### `monero-wallet-rpc`

Se lanza por sesión de wallet con:

```
monero-wallet-rpc --config-file /dev/shm/bunker-rpc-XXXX/rpc.conf
```

El archivo de configuración contiene:

```ini
wallet-dir=/ruta/data/wallet_ahorro
rpc-bind-ip=127.0.0.1
rpc-bind-port=<efímero>
rpc-login=bunker:<aleatorio>
log-file=/dev/null
offline=1                 # o daemon-address=...
[stagenet=1 | testnet=1]
```

No se pasa `--wallet-file`: el RPC arranca **sin wallet abierta** y espera un
`open_wallet`/`create_wallet` autenticado. Así la contraseña viaja en el cuerpo
JSON y no en `argv`. Después del arranque, el archivo de configuración se
borra; el proceso ya tiene sus credenciales en memoria.

### `qrencode`

Opcional. Se invoca sin shell:

```
qrencode -t ANSIUTF8 -m 1 -o - "monero:<dirección>"
```

El QR ocupa ~117 columnas; si la terminal es más estrecha se muestra solo la
dirección.

## Flujo de creación

```
Usuario                 bunker.py                    monero-wallet-rpc
  │                        │                                │
  ├─ nombre/password ─────►│                                │
  │                        ├─ start (wallet-dir) ──────────►│
  │                        │◄──── "Starting RPC server" ────┤
  │                        ├─ borra rpc.conf (ya leído)     │
  │                        ├─ create_wallet(filename, pass) ►│
  │                        │◄──────────── {} ───────────────┤
  │                        ├─ query_key(mnemonic) ──────────►│
  │                        │◄──────────── seed ─────────────┤
  │                        ├─ get_address ──────────────────►│
  │                        │◄──────────── address ──────────┤
  │◄─ mostrar semilla ─────┤                                │
  ├─ confirmar 3 palabras ►│                                │
  │                        ├─ close_wallet ────────────────►│
  │                        ├─ SIGTERM ──────────────────────►│
  │                        └─ borra /dev/shm/bunker-rpc-*    │
```

## Flujo de apertura y sesión

```
Usuario                 bunker.py                    monero-wallet-rpc
  │                        │                                │
  ├─ elegir wallet ───────►│                                │
  │                        ├─ start (wallet-dir) ──────────►│
  │◄─ pedir password ──────┤                                │
  ├─ password ────────────►│                                │
  │                        ├─ open_wallet(filename, pass) ─►│
  │                        │◄──── ok / Failed to open ──────┤
  │                        ├─ refresh ─────────────────────►│
  │                        ├─ get_balance / get_height ────►│
  │◄─ menú con saldo ──────┤                                │
  │                        │                                │
  ├─ recibir ─────────────►│ get_address / qrencode         │
  ├─ enviar ──────────────►│ confirmar + transfer ─────────►│
  │                        │◄──── tx_hash, fee ─────────────┤
  ├─ salir ───────────────►│ close_wallet + SIGTERM ───────►│
```

## Estados

```
INICIO
  └─ verificar data-dir / cifrado / binarios / lock
       └─ MENÚ WALLETS
            ├─ crear → CREANDO → semilla → confirmar → MENÚ
            ├─ abrir → AUTENTICANDO → SESIÓN
            │                           ├─ recibir
            │                           ├─ enviar → confirmar → transfer
            │                           ├─ actualizar
            │                           └─ cerrar
            └─ salir
```

## Decisiones y compensaciones

| Decisión | Motivo | Coste |
|---|---|---|
| RPC en vez de CLI | JSON, errores reales, `query_key`, sin parsear texto | Depende de un proceso extra |
| Arrancar RPC sin wallet | Contraseña fuera de `argv`/disco | Un paso RPC más (`open_wallet`) |
| Config en `/dev/shm` | No persistir credenciales RPC | Depende de tmpfs (Linux) |
| Digest aleatorio | Evita RPC local abierto | Implementación propia del handshake |
| `--offline` | Recepción/air-gap | Sin envío ni saldo fresco |
| Sin `shell=True` | Evita inyección | Más código de subprocess |
| Sin reintento en `transfer` | Evita doble gasto por timeout | Si falla la red, el usuario repite a mano |
| Semilla solo en pantalla | No crear copias en disco | Depende de que el usuario la copie bien |

## Manejo de errores

- **Binario ausente** → `DependencyError` con instrucciones.
- **Contraseña incorrecta** → `RPCError("Failed to open wallet")`; se permiten
  3 intentos sin reiniciar el RPC.
- **Nodo caído** → `refresh` falla, se muestra el saldo en caché y se avisa.
- **Timeout de `refresh`/`transfer`** → se cierra la conexión HTTP y **no** se
  reintenta una transacción.
- **Volumen no cifrado** → advertencia + confirmación literal.
- **Otra instancia** → `flock` no bloqueante y error claro.

## Extensiones previstas

- Restauración desde semilla (`restore_wallet` o CLI).
- Historial (`get_transfers`), subdirecciones (`create_address`).
- Cambio de contraseña (`change_wallet_password`).
- Exportación de tx key/proof.
- Modo “solo ver” (view-only) para una máquina online.
- Empaquetado en un solo binario (PyInstaller) si se quiere evitar Python.
