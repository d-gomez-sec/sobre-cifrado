# Ronda 0 · Especificación de Sobre cifrado

Fecha: 16-12-2026 · Carril: **vivo** (regla 0) · Estado: **pendiente de auditoría**

Esta ronda fija qué hace la herramienta, qué entradas recibe en la vida real, qué cuenta como salida incorrecta y con qué tests se demuestra. No se discute el alcance (regla 0): si una fila cambia de resultado según la opinión de alguien, está marcada como **C-n** y se decide en `DECISIONES.md`.

> **Prototipo previo.** Ya existe código (commits `ac0c332` y `e188862`, no publicados) escrito antes que esta ronda. Se trata como prototipo: **esta especificación manda sobre él**, y ninguna parte del prototipo cuenta como cerrada hasta que su fila de la matriz tenga un test. La columna «Prototipo» de la matriz dice cómo responde hoy, medido el 16-12-2026. Ver `DECISIONES.md`, entrada del 16-12-2026.

---

## 1. Alcance

**Hace:**

1. Cifra en el navegador un texto corto (contraseñas, datos de acceso) con una clave que eligen dos personas.
2. Produce **un único enlace** que lleva el texto cifrado en el fragmento (`#`), y opcionalmente el bloque `SOBRE2.` suelto.
3. Abre ese enlace o bloque con la clave y devuelve el texto original, o un error de un conjunto cerrado.
4. Aplica una caducidad que va dentro del sobre y está autenticada.
5. La página no puede hacer peticiones de red (CSP `connect-src 'none'`) ni ejecutar código que no sea suyo.

**No hace (fuera de alcance; no son hallazgos):**

- Lectura única o borrado del sobre: no hay servidor, por diseño.
- Caducidad «dura»: quien tenga la clave puede modificar el código y saltársela. Está documentado.
- Proteger frente a un dispositivo comprometido, una captura de pantalla o una clave enviada por el mismo chat.
- Cifrado asimétrico o intercambio de claves: la clave se acuerda fuera de banda.
- Archivos adjuntos.

---

## 2. Contrato del núcleo (`crypto.js`)

El núcleo es un módulo ES sin DOM ni red, importable desde Node ≥ 20. Para que los vectores oficiales se puedan aplicar, expone también las primitivas:

| Función | Entrada | Salida | Errores |
|---|---|---|---|
| `derivar(clave, sal, iteraciones, bytes)` | texto, `Uint8Array`, entero, entero | `Uint8Array` (PBKDF2-HMAC-SHA256) | — |
| `sellar(llave, iv, aad, datos)` | bytes de 32, 12, n, m | `cifrado ‖ etiqueta(16)` (AES-256-GCM) | — |
| `abrir(llave, iv, aad, sellado)` | ídem | `datos` | `clave` si la etiqueta no cuadra |
| `cifrar(texto, clave, ttl, ahora)` | texto, texto, ms (0 = nunca), ms | `"SOBRE2." + base64url` | `vacio`, `grande`, `clave-corta` |
| `descifrar(entrada, clave, ahora)` | enlace, fragmento o bloque; texto; ms | `{ texto, caduca }` | `formato`, `incompleto`, `clave`, `caducado` |
| `aEnlace(bloque)` / `deEnlace(entrada)` | — | fragmento `s2-…` ↔ bloque | `formato` |
| `generarClave(aleatorio?)` | fuente de bytes opcional (para tests) | `xxxx-xxxx-xxxx-xxxx-xxxx` | — |

**Conjunto cerrado de errores:** `formato`, `incompleto`, `clave`, `caducado`, `vacio`, `grande`, `clave-corta`. Cualquier otra excepción que salga del núcleo es un fallo.

### Formato SOBRE2

```
sal[16] · iv[12] · AES-256-GCM( caduca[8, uint64 BE, ms, 0 = nunca] · n[4, uint32 BE] · texto[n] · relleno ) · etiqueta[16]
llave = PBKDF2-HMAC-SHA256(normalizar(clave), sal, 600 000, 32)        → C-5
aad   = "SOBRE2"
relleno: aleatorio, hasta que (12 + n + relleno) sea múltiplo de 64
enlace: <página>#s2-<base32 RFC 4648, minúsculas, sin "=">
bloque: SOBRE2.<base64url RFC 4648 §5, sin "=">
```

Longitud válida del binario: `28 + 64·k + 16`, con `k ≥ 1`. Cualquier otra longitud es `incompleto` (si es menor que la siguiente válida) o `formato`.

---

## 3. Entradas realistas

| Entrada | De dónde sale |
|---|---|
| Clave generada `abcd-efgh-…` dictada por teléfono | Flujo principal |
| Clave escrita a mano con `ñ`, tildes o `€` | Usuario hispanohablante; macOS escribe la `ñ` descompuesta (NFD) y Windows/Android compuesta (NFC) |
| Clave con un espacio al final | Pegada desde una nota o un gestor de contraseñas |
| Clave con mayúsculas cambiadas | Dictado mal entendido |
| Enlace completo tocado en WhatsApp | Flujo principal |
| Enlace copiado a medias | Selección incompleta en el móvil |
| Enlace con un salto de línea o espacios en medio | Copiado desde un correo o una nota con ajuste de línea |
| Enlace con `?utm=…` delante del `#` | Apps que añaden parámetros de seguimiento |
| Solo el fragmento `s2-…` o solo el bloque `SOBRE2.…` | Copia parcial o uso del bloque suelto |
| Texto con emojis o en varias líneas | `usuario\ncontraseña` |
| Texto vacío o enorme (un documento pegado por error) | Error de uso |
| Sobre caducado o abierto con el reloj del móvil desajustado | Uso tardío |
| Sobre modificado a mano | Ataque o corrupción |

---

## 4. Qué es una salida incorrecta

Es incorrecta cualquier salida en la que:

1. `descifrar` devuelve un texto **distinto** del cifrado, o uno parcial, sin dar error.
2. Se abre un sobre **manipulado**: cualquier bit cambiado en sal, IV, cifrado, etiqueta, prefijo o versión.
3. Se abre un sobre **caducado**, o el error `caducado` aparece **sin haber comprobado antes la clave** (eso revelaría que el sobre existe y cuándo caduca a quien no tiene la clave).
4. El error **culpa a lo que no es**: un enlace cortado que responde `clave` hace que el usuario reintente la clave sin fin.
5. La **misma clave**, escrita por la misma persona en otro dispositivo, no abre el sobre (NFC/NFD, espacios en los extremos), según C-1.
6. El texto en claro o la clave salen de la página: en la URL, en el mensaje de WhatsApp, en `localStorage`/`sessionStorage`, o por la red.
7. El texto descifrado sigue en pantalla pasados 60 s, o el original sigue en el campo después de cifrar.
8. El núcleo lanza una excepción que no es del conjunto cerrado.
9. Dos enlaces distintos dan el mismo sobre (codificación no canónica), según C-3.

---

## 5. Matriz de tests

**Tipo:** ✚ positivo · ✖ negativo. **Verdad:** de dónde sale el resultado esperado. **Prototipo:** 🟢 pasa · 🔴 falla · ⚪ no se puede probar todavía (falta la interfaz del contrato).

### T · Tablas fijas (nacen congeladas, regla 0, excepción de volcado)

Ficheros versionados en `tests/vectores/`, copiados de **Wycheproof** (C2SP/wycheproof, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, 14-12-2026) y de **RFC 4648 §10**.

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| T1 | `derivar` reproduce los 60 vectores `pbkdf2_hmacsha256_test.json` | ✚ | Wycheproof | ⚪ |
| T2 | `sellar`/`abrir` reproducen los 39 vectores válidos de `aes_gcm_test.json` con llave 256, IV 96, etiqueta 128 | ✚ | Wycheproof | ⚪ |
| T3 | `abrir` rechaza con `clave` los 27 vectores inválidos (etiqueta modificada) del mismo grupo | ✖ | Wycheproof | ⚪ |
| T4 | base32: los 7 vectores RFC 4648 §10, en minúsculas y sin `=`, de ida y de vuelta | ✚ | RFC 4648 | 🟢 |
| T5 | base64url: los 7 vectores RFC 4648 §10 sin `=`, de ida y de vuelta | ✚ | RFC 4648 | 🟢 |
| T6 | El test cuenta los vectores cargados (60, 39, 27, 7, 7): un filtro roto que cargue 0 no puede pasar en verde | ✖ | Recuento | ⚪ |

### F · Formato

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| F1 | Longitud del binario = `28 + 64·k + 16` para n = 0…200 | ✚ | §2 | 🟢 |
| F2 | Frontera de relleno: n = 52 → k = 1; n = 53 → k = 2 | ✚ | §2 | 🟢 |
| F3 | Cambiar `SOBRE2` por `SOBRE1` o por otra versión en el bloque → error | ✖ | AAD | 🟢 |
| F4 | Dos cifrados del mismo texto con la misma clave → sal, IV y bloque distintos | ✚ | §2 | 🟢 |
| F5 | Cambiar un bit en cada zona (sal, IV, cifrado, etiqueta) → `clave` | ✖ | GCM | 🟢 |
| F6 | Sobre bien autenticado con `n` mayor que los datos (fabricado con `sellar`) → `formato` | ✖ | §2 | ⚪ |
| F7 | Bloque con relleno `=`, caracteres fuera del alfabeto o vacío → `formato` | ✖ | RFC 4648 | 🟢 |

### R · Ida y vuelta

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| R1 | ASCII, UTF-8 con `ñ €`, emoji y saltos de línea: sale idéntico | ✚ | — | 🟢 |
| R2 | Texto vacío → `vacio` al cifrar | ✖ | C-12 | 🔴 (lo cifra) |
| R3 | Texto en el límite de C-4 → cifra; límite + 1 byte → `grande` | ✖ | C-4 | 🔴 (sin límite) |
| R4 | El enlace del texto de tamaño máximo no supera la longitud fijada en C-4 | ✚ | C-4 | 🔴 |

### K · Clave

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| K1 | Clave distinta → `clave` | ✖ | GCM | 🟢 |
| K2 | `contraseña` en NFC al cifrar y en NFD al abrir → abre | ✚ | C-1 | 🔴 (`clave`) |
| K3 | Clave con espacios al principio o al final → abre | ✚ | C-1 | 🔴 (`clave`) |
| K4 | La misma clave con una mayúscula cambiada → `clave` | ✖ | C-1 | 🟢 |
| K5 | Clave de 11 caracteres (tras normalizar) → `clave-corta` al cifrar; de 12 → cifra | ✖ | C-6 | 🔴 (solo lo comprueba la interfaz) |
| K6 | `generarClave`: formato `([a-z2-9]{4}-){4}[a-z2-9]{4}`, solo el alfabeto sin ambigüedades | ✚ | §2 | 🟢 |
| K7 | `generarClave` con una fuente que entrega bytes ≥ 248: los descarta (muestreo sin sesgo); con el `%` directo, el test se pone rojo | ✖ | §2 | ⚪ |

### E · Caducidad

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| E1 | `ahora = caduca − 1` → abre; `ahora = caduca` → abre; `ahora = caduca + 1` → `caducado` | ✚✖ | C-7 | 🟢 |
| E2 | `caducado` no devuelve el texto, ni siquiera dentro del error | ✖ | §4.3 | 🟢 |
| E3 | Sobre caducado con clave incorrecta → `clave`, **no** `caducado` | ✖ | §4.3 | 🟢 |
| E4 | `ttl = 0` → abre con `ahora` + 100 años | ✚ | §2 | 🟢 |

### L · Enlace

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| L1 | URL completa, solo `#s2-…`, solo `s2-…` o el bloque `SOBRE2.…` → abren | ✚ | §2 | 🟢 |
| L2 | `?utm=x` u otra ruta delante del `#` → abre (solo cuenta el fragmento) | ✚ | §2 | 🟢 |
| L3 | Saltos de línea o espacios dentro del enlace → abre | ✚ | C-2 | 🔴 (`formato`) |
| L4 | Enlace al que le faltan caracteres del final → `incompleto`, **nunca** `clave` | ✖ | §2, §4.4 | 🔴 (`clave`) |
| L5 | base32 no canónico (`mz` en lugar de `my`) → `formato` | ✖ | C-3 | 🔴 (lo acepta) |
| L6 | Longitud base32 imposible (resto de 1, 3 o 6 caracteres) → `formato` | ✖ | RFC 4648 | 🔴 (lo descarta en silencio) |
| L7 | El fragmento solo usa `[a-z2-7]`, tras `s2-` | ✚ | §2 | 🟢 |

### X · Robustez del núcleo

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| X1 | 1000 entradas aleatorias (texto, bytes, prefijos válidos con basura) → solo errores del conjunto cerrado | ✖ | §2 | ⚪ (sin `incompleto`) |
| X2 | `descifrar` nunca devuelve texto junto a un error | ✖ | §4.1 | 🟢 |

### P · Página (prueba de humo en un navegador real, ver C-9)

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| P1 | La página carga sin violaciones de CSP ni errores de consola | ✚ | §1.5 | 🟢 (comprobado a mano) |
| P2 | `fetch` a cualquier origen, incluido el propio, falla | ✖ | CSP | 🟢 (a mano) |
| P3 | Cifrar → el campo del texto queda vacío | ✚ | §4.7 | 🟢 (a mano) |
| P4 | El enlace de WhatsApp contiene el enlace y el texto fijo; **ni el texto en claro ni la clave** | ✖ | §4.6 | ⚪ |
| P5 | Tras cifrar y descifrar, ni el texto ni la clave aparecen en `location`, `localStorage` ni `sessionStorage` | ✖ | §4.6 | ⚪ |
| P6 | Abrir `#s2-…` → pestaña Descifrar, sobre cargado y foco en la clave | ✚ | §1.3 | 🟢 (a mano) |
| P7 | Texto descifrado: difuminado al aparecer, y vacío a los 60 s (reloj simulado) | ✚✖ | §4.7 | ⚪ |
| P8 | Cada código de error muestra su mensaje; `incompleto` no menciona la clave | ✖ | §4.4 | 🔴 (no existe `incompleto`) |

**Recuento:** 45 filas · 25 negativas o mixtas · 11 en rojo en el prototipo · 10 sin poder probar todavía · 4 en verde solo comprobadas a mano (P1, P2, P3, P6).

---

## 6. Criterios pendientes de decisión (carril de criterio)

Cada uno tiene una propuesta. Lo que decida Diego se anota en `DECISIONES.md` con fecha y ya no se re-discute (regla 1).

| id | Pregunta | Propuesta | Filas |
|---|---|---|---|
| C-1 | ¿Se normaliza la clave? | Sí: Unicode NFC y recortar espacios en los extremos. Mayúsculas y minúsculas siguen distinguiéndose. | K2–K4 |
| C-2 | ¿Se toleran espacios y saltos de línea dentro del enlace pegado? | Sí: se eliminan antes de decodificar. | L3 |
| C-3 | ¿Se acepta base32 no canónico? | No: un sobre, un enlace. | L5 |
| C-4 | Tamaño máximo del texto | 2048 bytes UTF-8 (≈ 3 400 caracteres de enlace). | R3, R4 |
| C-5 | Iteraciones de PBKDF2 | 600 000 (OWASP 2023), fijas por versión de formato: cambiarlas exige SOBRE3. | Formato |
| C-6 | Longitud mínima de la clave | 12 caracteres tras normalizar, comprobado también en el núcleo. | K5 |
| C-7 | Frontera de caducidad y reloj | Abre si `ahora ≤ caduca`; se usa el reloj del receptor, sin margen. | E1 |
| C-8 | Opciones de caducidad | 1 h, 24 h (por defecto), 7 días, nunca. | Interfaz |
| C-9 | Prueba de humo de la página | Playwright con Chromium en la CI. jsdom no ejecuta `<script type="module">`. | P1–P8 |
| C-10 | Arnés | No se copia `tests/cargar.js` del kit: el núcleo es un módulo ES que Node importa directamente. Sí se copian la CI, el mínimo de tests y el informe JUnit. | Infraestructura |
| C-11 | Formato SOBRE1 del prototipo | Se elimina: nunca se publicó y mantenerlo amplía la superficie sin beneficio. | — |
| C-12 | Texto vacío | Error `vacio` en el núcleo, no solo en la interfaz. | R2 |

---

## 7. Carriles al empezar

- **Congelado:** los ficheros de `tests/vectores/` y las filas T1–T6.
- **Vivo:** núcleo, formato, interfaz, CI, README.
- **Criterio:** C-1 a C-12, hasta que se decidan.

## 8. Lo que esta ronda no decide

El diseño visual (ya alineado con las demás herramientas), los textos de la interfaz y el README. Son C (regla 3) y no bloquean.
