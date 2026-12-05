# Watch-only + firma offline

Esta es la mejora de seguridad más importante para el problema del **proceso
hostil del mismo UID**: la máquina que está conectada a Internet no tiene la
clave privada de gasto. Solo puede ver el saldo/historial y **preparar**
transacciones sin firmar. La firma ocurre en una máquina air-gapped.

> Estado: implementado en v0.4.0 como flujo de archivos. La creación de
> watch-only y `describe_transfer` están probadas contra `monero-wallet-rpc`
> 0.17.2; el flujo completo de firma/transmisión requiere una transacción con
> fondos reales, así que pruébalo primero en `stagenet`.

## Modelo

```
┌─────────────────────────────┐        USB          ┌─────────────────────────────┐
│ MÁQUINA ONLINE              │  unsigned_*.json    │ MÁQUINA OFFLINE             │
│ wallet watch-only           │ ──────────────────► │ wallet con clave de gasto   │
│ sin clave de gasto          │                     │ sin red                     │
│                             │ ◄────────────────── │                             │
│ 2) Preparar sin firmar      │  signed_*.json      │ f) Firmar desde archivo     │
│ u) Enviar firmada           │                     │                             │
└─────────────────────────────┘                     └─────────────────────────────┘
```

- **Online**: `monero-wallet-rpc` con una wallet watch-only (dirección + clave
  de vista). Puede consultar saldo/historial y construir transacciones sin
  firmar. No tiene clave de gasto.
- **Offline**: una wallet normal (con clave de gasto), en una máquina sin red.
  Firma el archivo y devuelve el archivo firmado.
- **Online**: la watch-only transmite el archivo firmado.

El proceso hostil en la máquina online puede ver el historial y proponer
transacciones, pero no puede firmar ni robar la semilla. La máquina offline
muestra el destino/monto/fee reales del `unsigned_txset` antes de firmar.

## 1. Preparar la máquina offline

En la máquina air-gapped, crea o restaura la wallet con clave de gasto:

```bash
# Sin red; usa el binario oficial verificado
monero-wallet-cli --offline --wallet-file /media/offline/wallet_spend \
  --generate-new-wallet /media/offline/wallet_spend
```

Apunta la dirección y la **clave de vista privada**:

```text
address
viewkey
```

La clave de vista permite ver todo el historial: trátala como secreto. No la
publiques ni la pegues en un chat.

## 2. Crear la watch-only en la máquina online

En la TUI, menú de wallets → `w) Crear watch-only (solo ver)`:

- nombre,
- contraseña,
- dirección pública,
- clave de vista privada (64 hex),
- altura de restauración,
- idioma.

La wallet queda marcada como `watch_only` en `meta.json`. No tiene semilla ni
clave de gasto.

## 3. Preparar una transacción sin firmar

En la máquina online, abre la watch-only y elige `2) Preparar envío (sin
firmar)`:

- dirección o URI `monero:`,
- monto,
- prioridad.

La TUI construye la transacción con `do_not_relay` y guarda un archivo en:

```text
data/outbox/unsigned_<wallet>_<UTC>.json
```

Formato aproximado:

```json
{
  "kind": "linux-wallet-bunker-unsigned",
  "version": 1,
  "network": "mainnet",
  "wallet": "wallet_online",
  "unsigned_txset": "...hex...",
  "destination": "...",
  "amount": 123000000000,
  "payment_id": "",
  "fee": 1230000
}
```

Antes de guardar, la TUI llama a `describe_transfer` sobre el `unsigned_txset`
y comprueba que el destinatario/monto coincidan con lo pedido.

Copia el archivo a un USB controlado. No lo envíes por email/chat.

## 4. Firmar en la máquina offline

En la máquina offline, abre la wallet con clave de gasto y elige:

```text
f) Firmar transacción desde archivo
```

Introduce la ruta del `unsigned_*.json`. La TUI:

1. Lee el archivo.
2. Llama a `describe_transfer` y muestra **destinatarios, montos, fee, cambio y
   payment ID reales** del txset.
3. Exige escribir exactamente `FIRMAR`.

El archivo firmado se guarda en:

```text
data/outbox/signed_<wallet>_<UTC>.json
```

No se transmite nada desde la máquina offline. Llévalo a la online por USB.

## 5. Transmitir desde la máquina online

En la watch-only online, elige:

```text
u) Enviar transacción firmada
```

Introduce el `signed_*.json`. La TUI pide escribir `TRANSMITIR` y llama a
`submit_transfer`. Muestra los `tx_hash` y actualiza el saldo.

## Comandos y opciones relevantes

- `--offline`: no conecta a ningún nodo; úsalo en la máquina offline.
- `--no-refresh`: no sincroniza al abrir; útil en offline.
- `f) Firmar`: firma un archivo unsigned con una wallet que tenga spend key.
- `u) Enviar firmada`: transmite un signed con una wallet online.
- `w) Watch-only`: crea una wallet solo con view key.

## Verificación y límites

- `describe_transfer` es la fuente de verdad del destino/monto antes de firmar;
  no confíes solo en los metadatos del archivo.
- La máquina online puede ser comprometida y proponer una transacción maliciosa;
  la offline debe mostrar y verificar antes de firmar. Un usuario que firma sin
  leer puede ser engañado.
- La máquina offline sigue siendo un punto crítico: si tiene malware en el
  momento de firmar, puede robar la semilla. Mantenla air-gapped y sin software
  innecesario.
- La watch-only revela historial y saldo; la view key es sensible.
- El fee estimado puede no estar disponible; el fee real se muestra al
  describir/firmar.
- No hay integración con hardware wallet todavía.
- No hay auditoría externa.

## Prueba recomendada

1. Crea dos wallets en `stagenet` (spend y watch-only).
2. Envía una cantidad pequeña de stagenet a la spend.
3. Prepara/firma/transmite una transacción de vuelta.
4. Verifica el txid en el explorador de stagenet.
5. Solo después pasa a mainnet con cantidades pequeñas.
