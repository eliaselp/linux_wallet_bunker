# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).
Versionado semántico.

## [0.7.0] — 2026-12-05

### Añadido

- Limpieza de pantalla con el comando `clear` (fallback ANSI), sin saltos de
  línea.
- Cancelación con `Esc` en menús, formularios, contraseñas, semilla y pausas:
  vuelve a la pantalla anterior; en el menú principal cierra la aplicación.
- Entrada de línea propia con edición básica (Backspace, Ctrl+U) y detección de
  `Esc`, usada por `ask`, `secret` y `pause`.

### Corregido

- El ratón y las flechas siguen funcionando tras los cambios de entrada.
- El perfil AppArmor permite `/usr/bin/clear` y terminfo para la limpieza.

## [0.6.0] — 2026-12-05

### Añadido

- **Navegación interactiva tipo GUI en terminal** para el menú de wallets y la
  sesión: flechas ↑/↓, Home/End, PageUp/PageDown, Enter, atajos numéricos y de
  letras, y **clic de ratón** (SGR mouse). Pantalla alternativa, caja Unicode,
  selección resaltada y pie con ayuda.
- Fallback numerado para terminales sin TTY/ratón.
- Atajos compatibles: `1-4`, `f`, `u`, `5`, `n`, `i`, `w`, `r`, `q`.

### Corregido

- Los atajos explícitos tienen prioridad sobre el índice numérico (por ejemplo
  `5` cierra la wallet aunque sea el quinto ítem de la lista).

## [0.5.0] — 2026-12-05

### Añadido

- El bootstrap idempotente de dependencias vive ahora en `bunker.py`:
  `--install-deps`, `--check-deps`, `--uninstall-deps`, con `--user`/`--system`,
  `--from-apt`, `--archive`, `--force`, `--dry-run`, `--no-path` y
  `--purge-cache`.
- `uninstall.sh`: espejo inverso de la instalación de dependencias. No borra
  wallets, `data/` ni paquetes del sistema; `--purge-cache` es explícito.
- Manifiesto de instalación en `~/.local/share/...` o
  `/etc/linux-wallet-bunker/...` para una desinstalación segura e idempotente.
- `bunker.py` detecta la instalación local de Monero sin depender de `PATH`.

### Eliminado

- `install-deps.sh` (su lógica quedó embebida en `bunker.py`).

## [0.4.0] — 2026-12-05

### Añadido

- **Watch-only + firma offline**: crear wallet solo con view key, preparar
  transacciones sin firmar, firmarlas en una máquina air-gapped y transmitir el
  archivo firmado. La firma verifica destino/monto/fee con `describe_transfer`.
- **Despliegue dedicado**: usuario Linux, VT de texto, AppArmor y lanzador;
  guía reproducible en `deploy/` y `deploy/README.md`.
- **Nodo TLS/auth/proxy**: `daemon_ssl`, CA/fingerprints, `daemon_login` y
  proxy SOCKS para Tor; se pasan a `monero-wallet-rpc`.
- `outbox/` para archivos de transacción; validación de symlinks/tamaño.
- `install-deps.sh` idempotente: detecta dependencias, instala Monero CLI
  oficial root/user, reutiliza descargas y no duplica `PATH`; fallback
  `--from-apt` para redes lentas. (Movido a `bunker.py` en 0.5.0.)
- Tests de watch-only, archivos de transacción, parámetros RPC y configuración
  del nodo.

### Notas

- El flujo watch-only/offline está probado en creación y descripción; la firma
  con fondos reales debe probarse en `stagenet`.
- La consulta directa de fee se omite si el nodo usa TLS/proxy/auth.

## [0.2.0] — 2026-12-04

### Añadido

- Restauración de wallets desde la TUI (`restore_deterministic_wallet`), con
  idioma y altura de restauración.
- Historial de transacciones (`get_transfers`): entradas, salidas, pendientes,
  pool y fallidas, con confirmaciones, altura, fee y txid.
- Estimación de comisión antes de firmar (`estimate_tx_size_and_weight` +
  `get_fee_estimate` del nodo) y comisión real después de firmar.
- Soporte de URIs `monero:` con `tx_amount` y `tx_payment_id` (16 hex).
- Validación de dirección y red contra `validate_address` del RPC.
- TLS efímero con certificado autofirmado y pinning SHA-256 para el RPC local;
  `--no-rpc-tls` solo para depuración.
- Bloqueo automático por inactividad (`idle_timeout`, 300 s por defecto).
- Tests de historial, fee, restore y TLS; documentación actualizada.
- Licencia AGPL-3.0-only, NOTICE, CONTRIBUTING y plantilla de CLA.

### Corregido / endurecido

- El RPC ya no usa HTTP plano por defecto.
- El certificado y la configuración del RPC se generan en `/dev/shm` y se
  desvinculan antes de esperar el arranque.
- Detección real de dm-crypt (sin falso positivo con LVM).
- `PR_SET_PDEATHSIG`, `PR_SET_DUMPABLE=0` y core dumps desactivados.
- Bloqueo de envío en offline y sin `seed_confirmed`.
- Montos sin comas ambiguas y con tope `uint64`.
- Lock y listado resistentes a symlinks.

## [0.1.0] — 2026-12-04

- Versión inicial: TUI, creación/apertura, recibir con QR, enviar con
  confirmación, saldo, modo offline, detección de volumen cifrado, CI.
