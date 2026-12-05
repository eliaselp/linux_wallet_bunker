# Arquitectura — Linux Wallet Bunker

## Vista general

```
┌─────────────────────────────────────────────────────────────┐
│                        Usuario (TTY)                        │
│                                                             │
│  bunker.py                                                  │
│  ├─ menú de wallets                                         │
│  ├─ crear / restaurar / autenticación                       │
│  ├─ recibir (dirección + QR)                                │
│  ├─ enviar (fee estimada + confirmación explícita)          │
│  ├─ historial / saldo / sincronización                      │
│  └─ bloqueo por inactividad                                 │
│                                                             │
│        HTTPS JSON-RPC en 127.0.0.1:puerto_efímero           │
│        + TLS pinneado + HTTP Digest (usuario/pass random)   │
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
monero-wallet-rpc --config-file /proc/self/fd/N
```

`N` es un fd heredado (`pass_fds`) de un archivo en `/dev/shm` que se
desvincula justo después de `Popen`; el hijo lo lee por el fd.

El archivo de configuración contiene:

```ini
wallet-dir=/ruta/data/wallet_ahorro
rpc-bind-ip=127.0.0.1
rpc-use-ipv6=0
rpc-bind-port=<efímero>
rpc-login=bunker:<aleatorio>
rpc-ssl=enabled
rpc-ssl-certificate=/dev/shm/bunker-rpc-XXXX/tls/cert.pem
rpc-ssl-private-key=/dev/shm/bunker-rpc-XXXX/tls/key.pem
log-file=/dev/null
offline=1                 # o daemon-address=...
[stagenet=1 | testnet=1]
```

No se pasa `--wallet-file`: el RPC arranca **sin wallet abierta** y espera un
`open_wallet`/`create_wallet` autenticado. Así la contraseña viaja en el cuerpo
JSON y no en `argv`. El archivo de configuración se pasa al hijo mediante un fd
heredado (`--config-file /proc/self/fd/N`) y su nombre se desvincula
inmediatamente, antes de esperar el arranque; el proceso ya tiene sus
credenciales en memoria. El certificado TLS y su clave se generan por sesión en
`/dev/shm`, se leen y se desvinculan en cuanto el servidor arranca; el cliente
fija su SHA-256 y aborta si no coincide. El hijo se lanza con
`PR_SET_PDEATHSIG=SIGTERM`, `PR_SET_DUMPABLE=0` y sin core dumps; antes de cada
RPC se comprueba que sigue vivo.

**Límite:** un proceso hostil del mismo UID todavía podría inspeccionar
`/proc/<pid>/fd/N` durante el arranque. No hay aislamiento real entre procesos
del mismo usuario; para eso hace falta otro UID/VM. TLS protege el canal, pero
no la memoria de un proceso comprometido. Si se usa `--no-rpc-tls`, el canal
vuelve a ser HTTP plano.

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
  ├─ "ya la copié" ───────►│ limpia pantalla                │
  ├─ confirmar 3 palabras ►│ (sin eco)                      │
  │                        ├─ close_wallet ────────────────►│
  │                        ├─ SIGTERM ──────────────────────►│
  │                        └─ desvincula rpc.conf de /dev/shm │
```

`meta.json` se crea con `seed_confirmed=false` y solo pasa a `true` si el quiz
se completa. Si queda `false`, la interfaz permite recibir pero bloquea enviar.

## Watch-only + firma offline

```
ONLINE (sin spend key)                     OFFLINE (air-gapped)
─────────────────────                      ────────────────────
watch-only wallet                          wallet con spend key
  │                                           │
  ├─ 2) Preparar sin firmar                    │
  │   transfer(do_not_relay=true)              │
  │   describe_transfer(unsigned_txset)        │
  │   outbox/unsigned_*.json ────── USB ─────► f) Firmar archivo
  │                                           │   describe_transfer
  │                                           │   verifica destino/monto/fee
  │                                           │   sign_transfer
  │◄──────────── signed_*.json ───────────────┘
  ├─ u) Transmitir firmada
  │   submit_transfer(signed_txset)
  └─ tx_hash
```

La wallet online solo tiene view key. La offline nunca se conecta; el archivo
firmado se transporta manualmente. `describe_transfer` es la fuente de verdad
para lo que se muestra antes de firmar. Detalle: `docs/OFFLINE-SIGNING.md`.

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
  └─ TTY / core dumps / data-dir existente y 0700
       └─ detectar dm-crypt (/proc/self/mountinfo + dm/uuid)
            └─ verificar binarios + lock
                 └─ MENÚ WALLETS
                      ├─ crear → CREANDO → semilla → quiz → MENÚ
                      ├─ restaurar → restore_deterministic_wallet → MENÚ
                      ├─ abrir → AUTENTICANDO → SESIÓN
                      │                           ├─ recibir
                      │                           ├─ enviar → validar → fee
                      │                           │         → confirmar → transfer
                      │                           ├─ actualizar
                      │                           ├─ historial (get_transfers)
                      │                           └─ cerrar / idle lock
                      └─ salir
```

## Decisiones y compensaciones

| Decisión | Motivo | Coste |
|---|---|---|
| RPC en vez de CLI | JSON, errores reales, `query_key`, sin parsear texto | Depende de un proceso extra |
| Arrancar RPC sin wallet | Contraseña fuera de `argv`/disco | Un paso RPC más (`open_wallet`) |
| Config en `/dev/shm` | No persistir credenciales RPC | Depende de tmpfs (Linux) |
| Digest aleatorio | Evita RPC local abierto | Implementación propia del handshake |
| `--offline` | Recepción/air-gap | Envío bloqueado y saldo en caché |
| Sin `shell=True` | Evita inyección | Más código de subprocess |
| Sin reintento en `transfer` | Evita doble gasto por timeout | Si falla la red, el usuario repite a mano |
| Semilla solo en pantalla | No crear copias en disco | Depende de que el usuario la copie bien; el quiz es básico |
| `seed_confirmed` en meta | Evita enviar sin respaldo confirmado | Se puede editar a mano; no es una prueba criptográfica |
| TLS por sesión + pinning | Protege contraseña/semilla de `CAP_NET_RAW` y de un impostor en el puerto | Depende de `openssl`; el mismo UID sigue fuera del modelo |
| Restaurar desde la TUI | Verificación real de la semilla antes de fondos | Escaneo desde altura 0 puede tardar |
| Historial `get_transfers` | Verificar pool/pendientes tras timeout | Requiere nodo online para pool fresco |
| Fee estimada (nodo + tamaño) | Evita sorpresas antes de firmar | Es aproximada; el fee real se conoce al firmar |
| Idle timeout | Reduce sesión desatendida | Cierra la wallet y pide contraseña otra vez |
| Watch-only + firma offline | La máquina online no tiene spend key | Requiere USB/air-gap y verificación manual |
| Usuario/VT/AppArmor | Reduce procesos del mismo UID y GUI | No sustituye a una VM/air-gap |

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

- Subdirecciones y etiquetas (`create_address`, `label_address`).
- Cambio de contraseña (`change_wallet_password`).
- Exportación de tx key/proof.
- Integración con hardware wallets (Ledger/Trezor).
- Empaquetado en un solo binario (PyInstaller) si se quiere evitar Python.
- Aislamiento del RPC en una VM dedicada; el usuario/VT/AppArmor ya está en
  `deploy/`.
