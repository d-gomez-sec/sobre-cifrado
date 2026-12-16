# Ronda 0 · Especificación de Sobre cifrado

Fecha: 16-12-2026 · Carril: **vivo** (regla 0) · Estado: **v3 · bloque de especificación cerrado** (regla 5; respuestas en §9 y §10)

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
| `derivar(clave, sal, iteraciones, bytes)` | texto **sin normalizar**, `Uint8Array`, entero, entero | `Uint8Array` (PBKDF2-HMAC-SHA256 sobre los bytes UTF-8 de `clave`, tal cual) | — |
| `sellar(llave, iv, aad, datos)` | bytes de 32, 12, n, m | `cifrado ‖ etiqueta(16)` (AES-256-GCM) | — |
| `abrir(llave, iv, aad, sellado)` | ídem | `datos` | `clave` si la etiqueta no cuadra |
| `cifrar(texto, clave, ttl, ahora)` | texto, texto, ms (0 = nunca), ms | `"SOBRE2." + base64url` | en este orden: `vacio`, `grande`, `clave-corta` (R2-6) |
| `descifrar(entrada, clave, ahora)` | enlace, fragmento o bloque; texto; ms | `{ texto, caduca }` | `formato`, `incompleto`, `clave`, `caducado` |
| `aEnlace(bloque)` / `deEnlace(entrada)` | — | fragmento `s2-…` ↔ bloque | `formato`, también si hay más de un candidato (P1) |
| `generarClave(aleatorio?)` | fuente de bytes opcional (para tests) | `xxxx-xxxx-xxxx-xxxx-xxxx` con el alfabeto de claves | — |

**Conjunto cerrado de errores:** `formato`, `incompleto`, `clave`, `caducado`, `vacio`, `grande`, `clave-corta`. Cualquier otra excepción que salga del núcleo es un fallo.

### Normalización de la clave (B1)

`normalizar(c) = c.normalize("NFC").trim()`. Se aplica **solo** en `cifrar` y `descifrar`, antes de llamar a `derivar`. `derivar` es la primitiva desnuda: T1 prueba PBKDF2 puro. El orden es: normalizar, después medir. La longitud se mide en **puntos de código** de la clave ya normalizada (`[...c].length`), no en unidades UTF-16.

### Alfabeto de claves (A2)

`abcdefghjkmnpqrstuvwxyz23456789`: 31 símbolos, que son `a–z` sin `i`, `l` ni `o`, más `2–9` (sin `0` ni `1`). Muestreo sin sesgo: se descarta todo byte ≥ `floor(256/31)·31 = 248`. Expresión regular exacta: `^([a-hjkmnp-z2-9]{4}-){4}[a-hjkmnp-z2-9]{4}$`.

### Propiedad P1 (escrita tras la ronda 2 de código)

**Ningún camino devuelve un texto o un sobre elegido entre varios candidatos sin que GCM lo haya autenticado.** Los pasos 3 a 5 pueden dejar más de un candidato posible (un enlace partido en líneas, o prosa debajo). Solo la etiqueta de GCM sabe cuál es el auténtico, y GCM necesita la clave. Por eso:

- `descifrar` prueba los candidatos contra GCM (paso 6) y abre el primero que se autentica;
- `aEnlace` y `deEnlace` no tienen clave y **no eligen**: con más de un candidato → `formato`.

Quien cambie el paso 3 tiene que mantener P1. Filas L3c y L3d; mutaciones M29 y M32.

### Extracción y comprobaciones de `descifrar`, en este orden (A1, B2, B3; texto vigente tras la ronda 1 de código)

1. **Localizar el marcador en el texto tal cual:** un `#` real seguido de `s2-`, o `s2-` al principio, o `SOBRE2.` al principio. Para `s2-` no se distinguen mayúsculas, y cualquiera de sus tres caracteres puede venir como `%XX` (`%73%32-`). `SOBRE2.` sí distingue mayúsculas (F3b). Un `%23` no es un `#`. Sin marcador → `formato`. Cualquier otro prefijo o versión → `formato`, antes de hacer ninguna cuenta.
2. **Decodificar `%XX` solo detrás del marcador `s2-`**, y solo cuando está bien formado (`%` + dos cifras hexadecimales). Un `%` mal formado se queda como está y corta la carga en el paso 3. La ruta de la URL no se toca: un `%` suelto en ella no afecta (L9b).
3. **Tomar la carga.** El alfabeto de la carga depende del marcador: **base32** (sin distinguir mayúsculas) tras `s2-`, **base64url** (`A–Z a–z 0–9 - _`) tras `SOBRE2.`.
   - **Por líneas (R2-2):** la carga se lee línea a línea. Cada línea aporta el tramo de caracteres del alfabeto con el que empieza (la primera, desde el marcador). Si un tramo termina antes del final de su línea, esa línea es la última que se lee. Una línea vacía, o que no empieza por carga, termina la lectura.
   - **Candidatos:** las concatenaciones de las líneas 1…j que superan los pasos 4 y 5, de la más larga a la más corta. La elección entre ellas la hace GCM en el paso 6 (P1).
   - **Fin del tramo:** si el carácter que corta el tramo es un espacio, un tabulador o uno de `. , ; : ! ? ) ] } > " ' » …`, lo que sigue se ignora. Si es cualquier otro carácter **ajeno al alfabeto de esa forma** (en base32: `0`, `1`, `8`, `9`, `@`, `+`…; en base64url: `@`, `+`, `/`, `=`…), pegado al tramo → `formato` (R2-1).
4. **Longitud → `incompleto`.** Si ningún candidato tiene una longitud posible (base32: resto 1, 3 o 6 módulo 8; base64url: resto 1 módulo 4) que decodifique a `28 + 64·k + 16` bytes con `k ≥ 1` → `incompleto`. **Todo problema de longitud es `incompleto`**, así que cortar el enlace da el mismo error sea cual sea `k`.
5. **Codificación canónica → `formato`.** Los bits sobrantes del último carácter tienen que ser 0; los candidatos que no lo cumplen se descartan. Si había candidatos de longitud válida y ninguno es canónico → `formato`. Esto se comprueba después de la longitud, porque un enlace cortado deja bits sobrantes que no son 0 y no debe dar `formato`.
6. **GCM → `clave`.** Una sola derivación de la llave (todos los candidatos comparten la sal y el IV). Se prueban los candidatos en orden y abre el primero que se autentica. Si no se autentica ninguno → `clave`.
7. **Coherencia interna → `formato`:** `12 + n ≤ datos`, `datos = 64·⌈(12 + n)/64⌉` (relleno entre 0 y 63) y el texto es UTF-8 válido (F6b).
8. **Caducidad → `caducado`.**

**Residuo conocido de L4:** si un corte quita exactamente 64·j bytes (102 o 103 caracteres base32 por cada 64 bytes), la longitud vuelve a ser válida. Entonces el resultado es `formato` (si los bits sobrantes no son 0) o `clave` (si lo son). Pasa solo con cortes de 102 o 103 caracteres por cada 64 bytes, y queda documentado en lugar de resuelto.

### Formato SOBRE2

```
sal[16] · iv[12] · AES-256-GCM( caduca[8, uint64 BE, ms, 0 = nunca] · n[4, uint32 BE] · texto[n] · relleno ) · etiqueta[16]
llave = PBKDF2-HMAC-SHA256(normalizar(clave), sal, 600 000, 32)        → C-5
aad   = "SOBRE2"
relleno: aleatorio, hasta que (12 + n + relleno) sea múltiplo de 64
enlace: <página>#s2-<base32 RFC 4648, minúsculas, sin "=">
bloque: SOBRE2.<base64url RFC 4648 §5, sin "=">
```

Longitud válida del binario: `28 + 64·k + 16`, con `k ≥ 1`. Cualquier otra longitud es `incompleto` (paso 4).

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
| Enlace seguido de un punto, una coma o un paréntesis | «Ábrelo aquí: https://…#s2-….» escrito a mano |
| Fragmento codificado con `%XX` | *Sospecho* que algunas apps lo hacen; no está verificado (regla 2) |
| Fragmento en mayúsculas | Copiado de un cartel o de un sistema que pasa todo a mayúsculas |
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
9. Dos codificaciones distintas del mismo binario se aceptan como el mismo sobre (codificación no canónica, C-3). Si se aceptan mayúsculas (C-15), no cuentan como codificación distinta.
10. Se abre un sobre cuyo `n` no cuadra con el relleno (más de 63 bytes de relleno o `n` mayor que los datos), y se devuelve un texto cortado (B2). Un `n` distinto pero coherente es un sobre legítimo distinto (F6).

---

## 5. Matriz de tests

**Tipo:** ✚ positivo · ✖ negativo. **Verdad:** de dónde sale el resultado esperado. **Prototipo:** 🟢 pasa · 🔴 falla · ⚪ no se puede probar todavía (falta la interfaz del contrato).

### T · Tablas fijas (nacen congeladas, regla 0, excepción de volcado)

Ficheros versionados en `tests/vectores/`, copiados de **Wycheproof** (C2SP/wycheproof, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, 14-12-2026) y de **RFC 4648 §10**.

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| T1 | `derivar` reproduce los 60 vectores `pbkdf2_hmacsha256_test.json`, con la contraseña tal cual (sin normalizar) | ✚ | Wycheproof | ⚪ |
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
| F3 | Cambiar `SOBRE2` por `SOBRE1`, `SOBRE3` o `s3-` → `formato`, antes de derivar (comprobable: no tarda lo que PBKDF2) | ✖ | §2 paso 2 | 🔴 (`SOBRE1` da `clave`) |
| F4 | Dos cifrados del mismo texto con la misma clave → sal, IV y bloque distintos | ✚ | §2 | 🟢 |
| F5 | Cambiar un bit en cada zona (sal, IV, cifrado, etiqueta) → `clave` | ✖ | GCM | 🟢 |
| F6 | Sobres bien autenticados fabricados con `sellar`: `n` mayor que los datos → `formato`; `n − 64` (relleno de 64 o más) → `formato`; `n − 1` dentro del mismo bloque → abre con `n − 1` caracteres (es un sobre legítimo distinto) | ✖✚ | §2 paso 7 | ⚪ |
| F7 | Bloque con relleno `=` o caracteres fuera del alfabeto → `formato`; bloque vacío → `incompleto` (paso 4; fe de erratas §11) | ✖ | RFC 4648, §2 paso 4 | 🟢 |

### R · Ida y vuelta

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| R1 | ASCII, UTF-8 con `ñ €`, emoji y saltos de línea: sale idéntico | ✚ | — | 🟢 |
| R2 | Texto vacío → `vacio` al cifrar | ✖ | C-12 | 🔴 (lo cifra) |
| R3 | Texto en el límite de C-4 → cifra; límite + 1 byte → `grande` | ✖ | C-4 | 🔴 (sin límite) |
| R4 | 2048 bytes → sobre de 2156 bytes y fragmento `s2-…` de 3453 caracteres exactos | ✚ | C-4, §2 | 🔴 (sin límite) |

### K · Clave

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| K1 | Clave distinta → `clave` | ✖ | GCM | 🟢 |
| K2 | `contraseña` en NFC al cifrar y en NFD al abrir → abre | ✚ | C-1 | 🔴 (`clave`) |
| K3 | Clave con espacios al principio o al final → abre | ✚ | C-1 | 🔴 (`clave`) |
| K4 | La misma clave con una mayúscula cambiada → `clave` | ✖ | C-1 | 🟢 |
| K5 | 11 caracteres → `clave-corta`; 12 → cifra; 11 útiles con un espacio a cada lado → `clave-corta` (separa «normalizar y medir» de «medir y normalizar»); 12 con espacios → cifra; 12 puntos de código de los que uno es un emoji (13 unidades UTF-16) → cifra, y 11 con emoji → `clave-corta` | ✖ | C-6, §2 | 🔴 (solo lo comprueba la interfaz) |
| K6 | `generarClave`: casa con `^([a-hjkmnp-z2-9]{4}-){4}[a-hjkmnp-z2-9]{4}$` en 10 000 generaciones (nunca `i`, `l`, `o`, `0`, `1`) | ✚✖ | §2 | 🟢 |
| K7 | `generarClave` con una fuente determinista: 247 → `9` (último símbolo) y se usa; 248 a 255 → se descartan. Mutaciones: `%` directo, umbral 238 o 256 → rojo | ✖ | §2 | ⚪ |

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
| L3 | Saltos de línea dentro del enlace → abre. Un espacio dentro → lo que sigue se ignora → `incompleto` | ✚✖ | C-2, §2 paso 3 | 🔴 (`formato`) |
| L3b | Enlace partido en 2 y en 3 líneas y seguido de `⏎que tal` o `⏎gracias!` → abre; lo mismo con el bloque `SOBRE2.` | ✚ | §2 paso 3 (R2-2) | 🔴 |
| L4 | Cortar 1, 2, 3… 101 caracteres del final con k = 1, 2, 3, 4 y 5 (los cinco restos válidos: 5, 4, 2, 0, 7) → `incompleto` siempre en ese rango, ni `formato` ni `clave` (fuera de él está el residuo de §2). Lo mismo con el bloque `SOBRE2.` | ✖ | §2 paso 4, §4.4 | 🔴 (`clave` siempre) |
| L5 | base32 no canónico (`mz` en lugar de `my`) → `formato` | ✖ | C-3 | 🔴 (lo acepta) |
| L6 | Restos imposibles (base32: 1, 3, 6 módulo 8; base64url: 1 módulo 4) → `incompleto` | ✖ | §2 paso 4 | 🔴 (`clave`) |
| L8 | Enlace seguido de `.`, `,`, `)`, `»` o `…`, o de un espacio y más texto → abre | ✚ | C-13 | 🟢 |
| L9 | Fragmento con `%XX` (todo o parte, incluido `%73%32-`) → abre; `%` mal formado → `formato` | ✚✖ | C-14 | 🔴 (`formato`) |
| L10 | Fragmento en mayúsculas → abre | ✚ | C-15 | 🔴 (`formato`) |
| L11 | Enlace `s2-` con un `8`, `0`, `1` o `@` pegado al final → `formato`. Bloque `SOBRE2.` que termina en `8`, `9`, `0` o `1` → abre (es carga); bloque con `@` o `+` pegado → `formato` | ✖✚ | §2 paso 3 | 🔴 (el enlace lo ignora y abre) |

### X · Robustez del núcleo

| id | Qué | Tipo | Verdad | Prototipo |
|---|---|---|---|---|
| X1 | 1000 entradas aleatorias (texto, bytes, prefijos válidos con basura) → solo errores del conjunto cerrado, y nunca texto junto a un error | ✖ | §2, §4.1 | ⚪ (sin `incompleto`) |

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

**Recuento (v3):** 48 filas · 28 negativas o mixtas · 16 en rojo en el prototipo · 10 sin poder probar todavía · 4 en verde solo comprobadas a mano (P1, P2, P3, P6).

---

## 6. Criterios pendientes de decisión (carril de criterio)

Cada uno tiene una propuesta. Lo que decida Diego se anota en `DECISIONES.md` con fecha y ya no se re-discute (regla 1).

| id | Pregunta | Propuesta | Filas |
|---|---|---|---|
| C-1 | ¿Se normaliza la clave? | Sí: Unicode NFC y recortar espacios en los extremos. Mayúsculas y minúsculas siguen distinguiéndose. | K2–K4 |
| C-2 | ¿Se toleran espacios y saltos de línea dentro del enlace pegado? | Saltos de línea sí (ajuste de línea al copiar). Un espacio termina la carga, para poder ignorar el texto que venga detrás (C-13). | L3 |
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
| C-13 | Puntuación o texto después del enlace | Se ignora lo que vaya tras un espacio o tras `. , ; : ! ? ) ] } > " ' » …` | L8 |
| C-14 | Fragmento con `%XX` | Se decodifica antes de todo lo demás | L9 |
| C-15 | base32 en mayúsculas | Se acepta (RFC 4648 lo define en mayúsculas); la forma canónica que se genera sigue siendo en minúsculas | L10 |

---

## 7. Carriles al empezar

- **Congelado:** los ficheros de `tests/vectores/` y las filas T1–T6.
- **Vivo:** núcleo, formato, interfaz, CI, README.
- **Criterio:** C-1 a C-15, hasta que se decidan.

## 8. Lo que esta ronda no decide

El diseño visual (ya alineado con las demás herramientas), los textos de la interfaz y el README. Son C (regla 3) y no bloquean.

---

## 9. Respuesta a la ronda 1 de auditoría (regla 11)

Ronda 1 · carril vivo · presupuesto consumido 6/6 (2 A). Sin código: las respuestas son cambios en esta especificación, y «test» quiere decir la fila que lo demuestra.

| id | estado | qué cambia | fila |
|---|---|---|---|
| A1 | **aceptado con test** | Confirmado: con k = 1 el enlace tiene resto 5 y con k = 2, resto 4, así que el mismo corte daba `incompleto` o `formato` según la longitud. Ahora **todo problema de longitud es `incompleto`** (§2 paso 4), y la comprobación canónica va después de la de longitud. F3 queda fijado en `formato` y se comprueba antes de derivar. El residuo de los cortes de exactamente 64·j bytes queda documentado. | L4 (k = 1…5, cortes de 1 a 101), L6, F3 |
| A2 | **aceptado con test** | El alfabeto no estaba definido en §2, y la expresión de K6 (`[a-z2-9]`, 34 símbolos) contradecía el umbral de K7, pensado para 31. Se fija el alfabeto exacto de 31 símbolos, con la expresión regular exacta, y K7 pasa a probar las fronteras 247 y 248. El prototipo ya generaba con 31: el error estaba en la especificación. | K6, K7 |
| B1 | **aceptado con test** | `normalizar` vive en `cifrar` y `descifrar`; `derivar` recibe la contraseña tal cual. El orden es normalizar y después medir, y se mide en puntos de código. | T1, K5 (pares de 11 y 12 con espacios y emoji) |
| B2 | **aceptado con test** | `descifrar` exige que `datos = 64·⌈(12 + n)/64⌉` (§2 paso 7). | F6 (`n − 64` → `formato`; `n − 1` → abre) |
| B3 | **aceptado con test** | Tres entradas nuevas en §3. Lo que dependía de opinión pasa a ser criterio (C-13, C-14, C-15). El uso de `%XX` por parte de las apps queda como «sospecho» (regla 2). Además, en el prototipo, un carácter ajeno pegado a la carga se ignoraba y el sobre abría: se añade L11. | L8, L9, L10, L11 |
| C1 | **aceptado** | §4.9 reescrito (codificaciones del mismo binario). R4 con cifra exacta (3453 caracteres; se ha comprobado el cálculo de la auditoría). X2 se funde en X1. L7 se elimina por duplicar T4. | R4, X1 |

**Al backlog** (notas de la auditoría, sin reabrir nada): BL-1 a BL-4.

---

## 10. Respuesta a la ronda 2 de auditoría · cierre del bloque (regla 5)

Ronda 2 · carril vivo · presupuesto consumido 6/6 (2 A). Se elige la versión correcta más simple (regla 5).

| id | estado | qué cambia | fila |
|---|---|---|---|
| R2-1 | **aceptado con test** | Confirmado: en 300 bloques generados aparecen como último carácter los 64 de base64url, incluidos `0`, `1`, `8` y `9`. El alfabeto de la carga, y por tanto qué es «ajeno», depende del marcador (§2 paso 3). | L11 |
| R2-2 | **aceptado con test** | La carga se lee por líneas y se toma la concatenación más larga con longitud válida. Reconstruye el enlace partido y deja fuera la prosa de la línea siguiente. | L3b |
| R2-3 | **aplazado** → BL-5 | `%XX` solo sobre el fragmento, no sobre toda la entrada. | L9b (en el backlog) |
| R2-4 | **aplazado** → BL-6 | `n − 1` con UTF-8 multibyte: decidir si la secuencia partida da `formato`. | F6b (en el backlog) |
| R2-5 | **aceptado** | L4 deja de decir «nunca» y remite al residuo. | L4 |
| R2-6 | **aceptado en parte** | §4.10 reescrito; orden de `cifrar` fijado (`vacio`, `grande`, `clave-corta`). La entrada con `#s2-` y `SOBRE2.` a la vez ya es BL-3. | — |

**Bloque cerrado.** Lo que sigue es código contra esta especificación, y los hallazgos se miden contra ella, no contra el prototipo.

---

## 11. Fe de erratas tras la ronda 1 de código

La especificación sigue cerrada. Estos cambios vienen de decisiones fechadas en `DECISIONES.md` (16-12-2026) y cada uno tiene su fila y su mutación.

| Dónde | Cambio | Fila |
|---|---|---|
| F7 | El bloque vacío es `incompleto` (manda el paso 4). | F7 |
| §2 paso 1 | `%XX` solo dentro del fragmento, y solo bien formado. El marcador se busca con un `#` real. | L9b |
| §2 paso 3 | Se prueban contra GCM todos los candidatos válidos y canónicos, del más largo al más corto. | L3c |
| §2 paso 7 | UTF-8 inválido en el texto → `formato`. | F6b |
| §2 paso 2 | `SOBRE2.` distingue mayúsculas. | F3b |
| Matriz | Fila nueva F8 (iteraciones y AAD fijados por un descifrador independiente). | F8 |

Tras la ronda 2 de código (cierre del bloque), los pasos 1, 2, 3, 5, 6 y 7 de §2 se han reescrito con este texto, para no depender de esta tabla (R3-3), y se ha añadido la propiedad P1 (R3-1).
