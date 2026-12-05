# Modelo de seguridad — Linux Wallet Bunker

Este documento describe qué protege el proyecto, qué **no** protege y cómo
operarlo sin autoengaños. Es un proyecto alpha y no ha sido auditado.

## 1. Activos a proteger

| Activo | Sensibilidad | Dónde vive |
|---|---|---|
| Semilla mnemónica (25 palabras) | Crítica: gastar todo | Solo en memoria y en papel/metal del usuario |
| Clave privada de gasto | Crítica | Cifrada dentro de `*.keys` de Monero |
| Clave privada de vista | Alta: ver historial | Cifrada dentro de `*.keys` de Monero |
| Contraseña de la wallet | Alta: descifra los archivos | Solo en memoria del usuario y de `monero-wallet-rpc` |
| Cache de la wallet | Media: historial, claves de transacciones | `data/<wallet>/<wallet>` |
| Dirección pública | Baja: es pública, pero vincula | Se muestra y puede copiarse |
| Metadatos locales | Baja | `meta.json` (red y fecha) |

## 2. Adversarios considerados

1. **Robo del USB, del disco o del portátil apagado.** Mitigación principal:
   volumen cifrado (LUKS/VeraCrypt) con passphrase fuerte.
2. **Pérdida o fallo del dispositivo.** Mitigación: semilla en papel/metal y
   restauración con `monero-wallet-cli`.
3. **Persona mirando la pantalla o el historial del terminal.** Mitigación:
   la semilla se muestra una vez, se pide confirmación, se limpia la pantalla;
   aun así, el scrollback y las capturas de pantalla existen.
4. **Proceso local hostil del mismo UID.** **No hay aislamiento real.** Puede
   leer `/proc`, ver archivos temporales durante el arranque y conectarse al
   RPC local si obtiene las credenciales; también puede hacer `ptrace` si el
   sistema lo permite. Mitigación parcial: nada de secretos en `argv`, RPC solo
   en loopback, puerto/Digest aleatorios, `/dev/shm` sin fallback y `PR_SET_DUMPABLE=0`.
   Para un bunker real, usa un usuario/VM dedicado.
5. **Proceso local con `CAP_NET_RAW`.** Con TLS activo (por defecto) no puede
   leer el cuerpo cifrado; el riesgo reaparece con `--no-rpc-tls`, porque el RPC
   usa HTTP plano y Digest solo autentica, no cifra. No desactives TLS en
   producción.
6. **Nodo remoto malicioso.** Mitigación: el nodo no puede firmar ni robar
   claves, pero ve tu IP y tus transacciones. Usa un nodo local o Tor.
7. **Malware/root/keylogger en el equipo.** **No hay mitigación real.** Si el
   sistema está comprometido, puede leer memoria, teclado, pantalla y archivos.
8. **Cadena de suministro del binario Monero.** Mitigación: descargar solo de
   `getmonero.org`, verificar firma GPG y hashes.

## 3. Decisiones de diseño

### 3.1 Motor `monero-wallet-rpc`, no `monero-wallet-cli`

Se eligió el RPC oficial por:

- JSON estructurado en lugar de parsear texto humano.
- `open_wallet` autentica sin pasar la contraseña por `argv`.
- `query_key` obtiene la semilla sin volver a pedir la contraseña.
- Errores con código y mensaje.
- `transfer` devuelve `tx_hash`, `fee` y `amount` de forma estable.

`monero-wallet-cli` sigue siendo útil para restaurar
(`--restore-deterministic-wallet`) y para verificar la semilla manualmente.

### 3.2 La contraseña no toca el disco

El flujo es:

1. `getpass` lee la contraseña sin eco.
2. Se envía al RPC local en el cuerpo JSON de `open_wallet` o `create_wallet`.
3. El RPC la usa para descifrar la wallet y la mantiene en su memoria.
4. El script borra su referencia a la contraseña al terminar.

No se usa `--password`, no se usa `--password-file`, no se escribe la
contraseña de la wallet en `/dev/shm`, no se registra en logs. La contrapartida: mientras la
sesión está abierta, la contraseña y las claves están en la memoria del proceso
`monero-wallet-rpc`. Eso es inevitable para firmar.

### 3.3 RPC local con autenticación

- Bind exclusivo a `127.0.0.1` (IPv4; se pasa `rpc-use-ipv6=0`).
- Puerto efímero elegido por el script (no 18083 fijo).
- Usuario fijo `bunker` y contraseña aleatoria de 32 bytes por sesión.
- HTTP Digest (el servidor de Monero no soporta Basic).
- **TLS activo por defecto** con un certificado autofirmado generado por
  `openssl` para esa sesión (`/dev/shm`, modo `0600`). El cliente fija el
  SHA-256 del certificado y aborta si no coincide; así un impostor en el puerto
  no puede hacerse pasar por el RPC ni leer el cuerpo del canal.
- El archivo de configuración con las credenciales se crea en `/dev/shm` con
  modo `0600`, se pasa al hijo mediante un fd heredado
  (`--config-file /proc/self/fd/N`) y su nombre se desvincula inmediatamente,
  antes de esperar a que el servidor esté listo. El certificado y la clave se
  desvinculan en cuanto el servidor arranca. No queda un archivo con nombre y no
  hay fallback a `/tmp`.
- El proceso se lanza en una sesión nueva (`start_new_session=True`), con
  `PR_SET_PDEATHSIG` para que muera si el padre desaparece, `PR_SET_DUMPABLE=0`
  y core dumps desactivados.
- Antes de cada llamada se comprueba que el proceso sigue vivo; si murió, la
  sesión se aborta en lugar de hablar con un impostor en el puerto.

`--no-rpc-tls` desactiva TLS solo para depuración; en ese modo el cuerpo del
RPC vuelve a ser HTTP plano y un proceso con `CAP_NET_RAW` podría capturar la
contraseña o la semilla.

**Lo que esto no resuelve:** un proceso hostil del mismo UID puede intentar leer
`/proc/<pid>/fd/N` durante la ventana de arranque, inspeccionar `/proc` o
quedarse con las credenciales del RPC. El modelo asume que no hay procesos
hostiles del mismo UID en la máquina; si los hay, usa un usuario/VM dedicado.
TLS no protege contra un kernel/root comprometido ni contra `ptrace` permitido.

### 3.4 Semilla

- Se obtiene con `query_key` justo después de crear la wallet.
- Se muestra en pantalla una sola vez, en filas de cinco palabras.
- Antes del quiz se limpia la pantalla; las tres palabras se piden sin eco.
- No se escribe en `meta.json`, ni en logs, ni en el portapapeles.
- `meta.json` guarda `seed_confirmed: false` al crear; solo pasa a `true` si el
  quiz se completa. Si queda en `false`, la interfaz **bloquea los envíos**.
- Aun así, tres palabras no demuestran que la semilla esté bien respaldada.
  Haz una restauración de prueba (opción `i` de la TUI o `monero-wallet-cli`)
  antes de recibir fondos.
- Después de confirmar se limpia la pantalla, pero **el scrollback y las
  capturas pueden conservarla**. Cierra el terminal o bórralo si es sensible.
- Si la confirmación falla, la wallet queda creada pero el script avisa: no
  enviar fondos hasta recuperar la semilla con `monero-wallet-cli`.

### 3.5 Cifrado en reposo

El script no cifra las wallets: lo hace Monero (`.keys`) y, sobre todo, el
volumen completo. `data/` debe estar en:

- LUKS (dm-crypt), o
- VeraCrypt (dm-crypt), o
- gocryptfs / CryFS / encfs (`fuse.*`).

La detección lee `/proc/self/mountinfo` (sin `findmnt`) y consulta
`/sys/dev/block/<major:minor>/dm/uuid`; solo acepta uuid `CRYPT-*`, no cualquier
`/dev/mapper/*`. También recorre `slaves` para detectar LUKS debajo de LVM. Un
LVM normal (`LVM-*`) se considera **no cifrado**. Aun así, verifica tú mismo con
`cryptsetup status` y `lsblk`.

El data-dir debe existir, pertenecer al usuario y tener modo `0700`. No se crea
automáticamente salvo `--init-data-dir`, y nunca se crean padres/mountpoints. Si
no parece cifrado, muestra una advertencia y exige escribir `ENTENDIDO`;
`--allow-unencrypted` solo debe usarse en pruebas.

### 3.6 Integridad de la operación

- Validación de nombre de wallet: sin `/`, sin `..`, longitud y alfabeto
  limitados; se ignoran symlinks y entradas fuera del data-dir.
- Validación de dirección: longitud 95/106 y alfabeto Base58 de Monero; además
  se llama a `validate_address` del RPC para comprobar checksum y red. Las URI
  `monero:` aceptan `tx_amount` y `tx_payment_id` (16 hex); los parámetros no
  soportados se rechazan en lugar de ignorarlos.
- Monto con `Decimal`, máximo 12 decimales, sin comas ambiguas (`1,000`), tope
  `uint64` y precisión explícita.
- Restauración con `restore_deterministic_wallet`: la semilla se pide sin eco y
  la dirección resultante se muestra para compararla con la esperada.
- Historial `get_transfers` para verificar pool/pendientes antes de reintentar
  un envío tras un timeout.
- Fee estimada con `estimate_tx_size_and_weight` + `get_fee_estimate` del nodo;
  se muestra como aproximada y la comisión real se muestra después de firmar.
- `transfer` **nunca** se reintenta automáticamente ante timeout, para evitar
  un doble envío; si el usuario interrumpe con Ctrl-C, se avisa de que la
  transacción pudo haberse emitido.
- Confirmación literal `ENVIAR` antes de firmar; se bloquea en `--offline` y si
  `seed_confirmed` es `false`.
- Bloqueo `flock` con `O_NOFOLLOW` y comprobación de `nlink`, para evitar dos
  instancias y symlinks/hardlinks maliciosos.

### 3.7 Watch-only + firma offline

- La máquina online puede usar una wallet **watch-only** (dirección + view key):
  no tiene clave de gasto y no puede firmar ni extraer la semilla.
- Las transacciones sin firmar se guardan en `outbox/` con modo `0600`; se
  validan tamaño, symlinks y estructura JSON.
- La máquina air-gapped, con la wallet de gasto, llama a `describe_transfer`
  sobre el `unsigned_txset` y muestra **destinatarios, montos, fee y cambio
  reales** antes de exigir `FIRMAR`.
- La watch-only online transmite el `signed_txset` con `submit_transfer` y pide
  `TRANSMITIR`.
- Un proceso hostil online puede ver el historial (view key) y proponer
  transacciones, pero no firmar. La verificación offline es la última barrera
  contra una transacción manipulada.
- El despliegue con usuario dedicado/VT/AppArmor está en `deploy/README.md`;
  reduce la superficie de la máquina que ejecuta la TUI, pero no sustituye a la
  separación offline.

## 4. Riesgos residuales

Estos riesgos **no** están resueltos:

1. **Root/malware/keylogger.** Puede leer memoria, teclado y pantalla.
2. **Procesos hostiles del mismo UID.** No hay aislamiento real; pueden leer
   `/proc`, el config temporal durante el arranque y hablar con el RPC si
   obtienen las credenciales. Mitigación real: watch-only + firma offline
   (`docs/OFFLINE-SIGNING.md`) o hardware wallet; el despliegue con usuario/VT
   dedicado (`deploy/README.md`) reduce la superficie pero no aísla del todo.
3. **`CAP_NET_RAW` en loopback.** Con TLS activo (por defecto) el canal está
   cifrado y pinneado; el riesgo vuelve si se usa `--no-rpc-tls`, porque Digest
   no cifra el cuerpo. No desactives TLS en producción.
4. **Swap/hibernación sin cifrar.** Las claves descifradas pueden terminar en
   swap. Desactiva swap o usa swap cifrada.
5. **Cold boot / DMA / Thunderbolt.** Un atacante con acceso físico y equipo
   especializado puede leer RAM.
6. **Capturas de pantalla, grabadores de terminal, scrollback, portapapeles.**
   No uses el QR con `scrot` ni copies la semilla. La TUI exige TTY, pero no
   controla el emulador de terminal.
7. **Nodo remoto.** Ve tu IP, la hora y el txid; no ve la semilla. Para privacidad
   fuerte, nodo local o Tor.
8. **Compromiso de la cadena de suministro de Monero, `qrencode` o el propio
   `PATH`.** Se verifica que el binario sea regular, del usuario/root y no
   escribible por grupo/otros, pero no se verifica firma en cada ejecución.
9. **Python no garantiza el borrado seguro de strings en memoria.** `del` no
   sobrescribe la memoria; el GC puede dejar copias. Asume que la contraseña
   vive en RAM durante la sesión.
10. **El cache de Monero puede contener claves de transacciones.** Está dentro
    del volumen cifrado, pero sigue siendo sensible.
11. **Core dumps / ptrace.** Se desactivan core dumps y `PR_SET_DUMPABLE`, pero
    un kernel comprometido o root pueden saltárselo.
12. **LVM/ZFS/otros cifrados no detectados.** La detección cubre dm-crypt y
    FUSE; ZFS nativo, discos externos con cifrado propietario o configuraciones
    raras pueden dar falso negativo (se avisa) o falso positivo (verifica a mano).
13. **Fuentes de aleatoriedad del sistema.** Si `/dev/urandom` está comprometido,
    no hay nada que el script pueda hacer.
14. **No hay auditoría externa.** El código es corto y legible, pero no es una
    garantía.

## 5. Checklist operativo

Antes de usar fondos reales:

- [ ] Verifiqué la firma GPG y el SHA256 del paquete Monero.
- [ ] El volumen es LUKS/VeraCrypt y tiene una passphrase fuerte.
- [ ] Confirmé con `cryptsetup status` / `lsblk` que el data-dir está sobre
      dm-crypt, no solo sobre LVM.
- [ ] `data/` existe, es mío, tiene modo `0700` y está en el volumen cifrado,
      no en el disco del sistema.
- [ ] Desactivé swap o usé swap cifrada.
- [ ] Verifiqué que `rpc_tls = true` y que no uso `--no-rpc-tls` en producción.
- [ ] Probé crear/abrir/recibir/enviar en `stagenet`.
- [ ] Probé el historial y la estimación de comisión con un nodo real.
- [ ] Guardé la semilla en papel/metal, fuera del equipo.
- [ ] **Restauré la wallet desde la semilla** en una wallet de prueba y comparé
      la dirección (la TUI ya permite hacerlo con `i`).
- [ ] Sé restaurar la wallet con `monero-wallet-cli`.
- [ ] Configuré `idle_timeout` y entiendo que cierra la wallet por inactividad.
- [ ] Uso un nodo local o Tor si me importa la privacidad de red.
- [ ] No hay cámaras, grabs o screen sharing cuando veo la semilla.
- [ ] Uso una cuenta/VM dedicada y no ejecuto procesos no confiables del mismo
      UID mientras la wallet está abierta. Si no, uso watch-only + firma offline.
- [ ] Probé el flujo watch-only/offline con `stagenet` antes de mainnet.
- [ ] Entiendo que root/malware puede robar todo.

## 6. Respuesta a incidentes

**Si crees que la semilla se filtró:**

1. Abre la wallet cuanto antes en un equipo limpio.
2. Envía todo el saldo a una wallet nueva (semilla nueva) con prioridad alta.
3. No reutilices la semilla ni la contraseña.
4. Revisa transacciones y retira fondos de subdirecciones.

**Si pierdes el dispositivo:**

1. No necesitas el dispositivo: restaura desde la semilla.
2. Si además perdiste la semilla, los fondos son irrecuperables.

**Si el USB se pierde pero el volumen estaba montado/desbloqueado:**

1. Asume compromiso: mueve fondos a una wallet nueva.
2. Cambia contraseñas y revisa el equipo.

## 7. Reportar vulnerabilidades

Abre un issue privado en GitHub o contacta al autor. No publiques semillas,
direcciones con fondos ni datos de transacciones reales.
