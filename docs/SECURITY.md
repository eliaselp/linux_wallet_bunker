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
4. **Proceso local sin privilegios espiando `ps`, `/proc` o el puerto RPC.**
   Mitigación: nada de secretos en `argv`; RPC solo en loopback, con puerto y
   Digest aleatorios; configuración efímera en `/dev/shm`.
5. **Nodo remoto malicioso.** Mitigación: el nodo no puede firmar ni robar
   claves, pero ve tu IP y tus transacciones. Usa un nodo local o Tor.
6. **Malware/root/keylogger en el equipo.** **No hay mitigación real.** Si el
   sistema está comprometido, puede leer memoria, teclado, pantalla y archivos.
7. **Cadena de suministro del binario Monero.** Mitigación: descargar solo de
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
contraseña en `/dev/shm`, no se registra en logs. La contrapartida: mientras la
sesión está abierta, la contraseña y las claves están en la memoria del proceso
`monero-wallet-rpc`. Eso es inevitable para firmar.

### 3.3 RPC local con autenticación

- Bind exclusivo a `127.0.0.1` (y `::1` por defecto de Monero).
- Puerto efímero elegido por el script (no 18083 fijo).
- Usuario fijo `bunker` y contraseña aleatoria de 32 bytes por sesión.
- HTTP Digest (el servidor de Monero no soporta Basic).
- El archivo de configuración con esas credenciales se crea en `/dev/shm` con
  modo `0600`, se lee al arrancar y se sobrescribe/borra inmediatamente.
- El proceso se lanza en una sesión nueva (`start_new_session=True`) y se
  termina al cerrar la wallet.

Un proceso local del mismo usuario podría intentar conectarse al puerto, pero
necesita las credenciales aleatorias. Un proceso con `ptrace` o root puede leer
la memoria del RPC; eso ya está fuera del modelo.

### 3.4 Semilla

- Se obtiene con `query_key` justo después de crear la wallet.
- Se muestra en pantalla una sola vez, en filas de cinco palabras.
- Se piden tres palabras al azar para confirmar que el usuario la copió.
- No se escribe en `meta.json`, ni en logs, ni en el portapapeles.
- Después de confirmar se limpia la pantalla, pero **el scrollback y las
  capturas pueden conservarla**. Cierra el terminal o bórralo si es sensible.
- Si la confirmación falla, la wallet queda creada pero el script avisa: no
  enviar fondos hasta recuperar la semilla con `monero-wallet-cli`.

### 3.5 Cifrado en reposo

El script no cifra las wallets: lo hace Monero (`.keys`) y, sobre todo, el
volumen completo. `data/` debe estar en:

- LUKS (`/dev/mapper/...`), o
- VeraCrypt (`/dev/mapper/veracrypt...`), o
- gocryptfs / CryFS / encfs (`fuse.*`).

El script detecta el punto de montaje con `findmnt`. Si no parece cifrado,
muestra una advertencia y exige escribir `ENTENDIDO`; `--allow-unencrypted` solo
debe usarse en pruebas.

### 3.6 Integridad de la operación

- Validación de nombre de wallet: sin `/`, sin `..`, longitud y alfabeto
  limitados.
- Validación de dirección: longitud 95/106 y alfabeto Base58 de Monero; el RPC
  valida el checksum final.
- Monto con `Decimal`, máximo 12 decimales, conversión exacta a piconeros.
- `transfer` **nunca** se reintenta automáticamente ante timeout, para evitar
  un doble envío.
- Confirmación literal `ENVIAR` antes de firmar.
- Bloqueo `flock` para evitar dos instancias sobre el mismo `data/`.

## 4. Riesgos residuales

Estos riesgos **no** están resueltos:

1. **Root/malware/keylogger.** Puede leer memoria, teclado y pantalla.
2. **Swap/hibernación sin cifrar.** Las claves descifradas pueden terminar en
   swap. Desactiva swap o usa swap cifrada.
3. **Cold boot / DMA / Thunderbolt.** Un atacante con acceso físico y equipo
   especializado puede leer RAM.
4. **Capturas de pantalla, grabadores de terminal, scrollback, portapapeles.**
   No uses el QR con `scrot` ni copies la semilla.
5. **Nodo remoto.** Ve tu IP, la hora y el txid; no ve la semilla. Para privacidad
   fuerte, nodo local o Tor.
6. **Compromiso de la cadena de suministro de Monero o de `qrencode`.** Verifica
   firmas; idealmente compila desde fuente.
7. **Python no garantiza el borrado seguro de strings en memoria.** `del` no
   sobrescribe la memoria; el GC puede dejar copias. Asume que la contraseña
   vive en RAM durante la sesión.
8. **El cache de Monero puede contener claves de transacciones.** Está dentro
   del volumen cifrado, pero sigue siendo sensible.
9. **Fuentes de aleatoriedad del sistema.** Si `/dev/urandom` está comprometido,
   no hay nada que el script pueda hacer.
10. **No hay auditoría externa.** El código es corto y legible, pero no es una
    garantía.

## 5. Checklist operativo

Antes de usar fondos reales:

- [ ] Verifiqué la firma GPG y el SHA256 del paquete Monero.
- [ ] El volumen es LUKS/VeraCrypt y tiene una passphrase fuerte.
- [ ] `data/` está en el volumen cifrado, no en el disco del sistema.
- [ ] Desactivé swap o usé swap cifrada.
- [ ] Probé crear/abrir/recibir/enviar en `stagenet`.
- [ ] Guardé la semilla en papel/metal, fuera del equipo.
- [ ] Sé restaurar la wallet con `monero-wallet-cli`.
- [ ] Uso un nodo local o Tor si me importa la privacidad de red.
- [ ] No hay cámaras, grabs o screen sharing cuando veo la semilla.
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
