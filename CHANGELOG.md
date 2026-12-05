# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).
Versionado semántico.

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
