# Hardware wallet (roadmap)

Estado: **no implementado**. Esta nota fija el diseño para una futura versión.

## Por qué

La watch-only + firma offline ya saca la clave de gasto de la máquina online,
pero la máquina air-gapped sigue teniendo la semilla en RAM al firmar. Una
hardware wallet elimina ese último punto: la clave nunca sale del dispositivo y
el usuario confirma destino/monto en una pantalla que no controla el host.

## Objetivo

- La TUI construye una transacción sin firmar (watch-only o spend wallet).
- El dispositivo (Ledger/Trezor con soporte Monero) firma.
- La TUI transmite el `signed_txset` con `submit_transfer`.
- El usuario verifica en el dispositivo el destino, monto y fee; el host no
  puede cambiar la transacción sin que el dispositivo lo detecte.

## Enfoques posibles

1. **Usar `monero-wallet-cli`/`monero-wallet-rpc` con soporte de dispositivo**
   (`--generate-from-device`, `--hw-device`) y orquestarlo desde la TUI. Es el
   camino de menor riesgo: la criptografía y el protocolo quedan en Monero.
2. **Integración directa** con la API del dispositivo (Ledger app Monero,
   Trezor). Más trabajo y más superficie de error; no recomendado para v1.

## Requisitos de diseño

- El host nunca debe recibir la semilla ni la clave de gasto.
- La pantalla del dispositivo es la fuente de verdad para destino/monto/fee.
- La TUI debe mostrar el mismo resumen y pedir confirmación explícita, sin
  confiar solo en el archivo.
- Si el dispositivo no está conectado, la app debe fallar cerrada y no caer a
  una wallet software.
- El flujo debe probarse en `stagenet` con el dispositivo real antes de mainnet.

## Pendientes

- Verificar qué versiones de Monero CLI soportan el dispositivo objetivo.
- Diseñar la selección de wallet/dispositivo y el manejo de errores.
- Añadir tests de integración con un dispositivo (no en CI).
- Documentar el modelo de amenaza: malware puede proponer una transacción, pero
  no puede firmarla sin confirmación física.
