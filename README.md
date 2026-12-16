# Sobre cifrado

[![tests](https://github.com/d-gomez-sec/sobre-cifrado/actions/workflows/tests.yml/badge.svg)](https://github.com/d-gomez-sec/sobre-cifrado/actions/workflows/tests.yml)

**▶ Pruébalo aquí:** https://d-gomez-sec.github.io/sobre-cifrado/

Para pasar una contraseña o cualquier dato sensible por WhatsApp (o cualquier otro chat) sin que quede legible. Se cifra en tu navegador y viaja en un solo enlace. Quien lo recibe necesita además la clave, que se le dice por otro canal.

WhatsApp cifra los mensajes mientras viajan, pero al llegar se quedan en claro en el chat, en las copias de seguridad del móvil y en la vista previa de las notificaciones. Con esta herramienta, lo que queda ahí es un enlace que sin la clave no sirve de nada.

![Pantalla principal](docs/pantalla-principal.png)

---

## Cómo se usa

1. Escribe el secreto y pulsa **Generar clave**. La clave sale deletreada para poder dictarla («k de Kilo, m de Madrid…»).
2. Elige cuándo caduca y pulsa **Cifrar** y después **Enviar por WhatsApp**.
3. Dicta la clave por teléfono. Nunca por el mismo chat.
4. La otra persona toca el enlace, la página se abre con el sobre ya cargado, escribe la clave y lo lee. No necesita cuenta ni instalar nada.

---

## Cómo funciona

```
 EMISOR (navegador)                                     RECEPTOR (navegador)
 ──────────────────                                     ────────────────────
 texto + caducidad + relleno                            #s2-…  →  bytes
        │                                                        │
 clave ─┤ PBKDF2-SHA256 · 600 000 it. · sal 16 B                  │ misma derivación con la sal del sobre
        ▼                                                        ▼
 AES-256-GCM (IV 12 B, AAD "SOBRE2")  ──►  enlace  ──WhatsApp──►  AES-256-GCM: descifra y verifica
                                          …/sobre-cifrado/#s2-<base32>
                                          └── el fragmento (#) no se envía al servidor ──┘
              clave ─────────────────────── teléfono / en persona ──────────────────────►
```

| Pieza | Para qué |
|---|---|
| AES-256-GCM | Cifrado autenticado: si cambia un solo bit del sobre, no se abre. |
| PBKDF2-SHA256, 600 000 iteraciones | Convierte la clave en una llave de 256 bits y encarece cada intento de fuerza bruta. Es la cifra que recomienda OWASP (2023) para PBKDF2-SHA256. |
| Sal aleatoria de 16 bytes | La misma clave da una llave distinta en cada sobre, así que no sirven tablas precalculadas. |
| IV aleatorio de 12 bytes | Lo exige GCM: no se puede repetir con la misma llave. |
| AAD `"SOBRE2"` | El prefijo de versión va autenticado, así que nadie puede hacer pasar un sobre por una versión anterior para saltarse la caducidad. |
| Relleno a múltiplos de 64 bytes | Oculta la longitud exacta del secreto. |
| Caducidad cifrada | La fecha va dentro del sobre; si se modifica, el sobre no se abre. |
| Fragmento `#` en base32 | El sobre viaja en el enlace, pero esa parte no se envía al servidor en la petición HTTP. |

Formato binario:

```
sal[16] · iv[12] · AES-GCM( caducidad[8] · longitud[4] · texto · relleno ) · etiqueta[16]
```

---

## Modelo de amenazas

| Amenaza | ¿Protege? | Por qué |
|---|---|---|
| Alguien lee el chat, una copia de seguridad o una notificación | ✅ | Solo ve el enlace cifrado. |
| El enlace se reenvía o se filtra | ✅ | Sin la clave no se puede abrir. |
| Alguien modifica el sobre por el camino | ✅ | AES-GCM lo detecta y se niega a descifrar. |
| Fuerza bruta contra la clave | ✅ con clave generada | Unos 99 bits de entropía y 600 000 iteraciones por intento. Con una clave débil elegida a mano, ❌. |
| El servidor que aloja la página (GitHub Pages) | ✅ en parte | No recibe el fragmento `#`. Pero es quien sirve el código, y si alguien lo manipulara podría robar claves. Para eso el código es abierto y no tiene dependencias. |
| Scripts inyectados o fuga de datos desde la página | ✅ | La CSP solo permite el código propio (`script-src 'self'`) y prohíbe cualquier conexión de red (`connect-src 'none'`). |
| La clave viaja por el mismo chat | ❌ | Rompe todo el modelo; por eso se insiste en usar otro canal. |
| Móvil desbloqueado, malware o captura de pantalla | ❌ | Ninguna herramienta de este tipo puede evitarlo. |
| Que el mensaje solo se pueda leer una vez | ❌ | Haría falta un servidor que borrara el secreto, y esta herramienta no tiene servidor. |
| Caducidad | ⚠️ blanda | La página no abre un sobre caducado, pero quien tenga la clave podría modificar el código y abrirlo. |

Entre «sin servidor» y «se lee una sola vez», se eligió lo primero. Los servicios de un solo uso (PrivateBin, Yopass) obligan a confiar en quien opera el servidor y a mantenerlo. Aquí no hay nada que operar ni nada guardado que robar, a cambio de que el sobre no se autodestruya: hay que borrar el mensaje del chat a mano.

---

## Estructura del repositorio

```
index.html                  ← la página
style.css                   ← estilos
app.js                      ← interfaz (DOM, botones, borrado automático)
crypto.js                   ← todo el cifrado; sin dependencias ni acceso al DOM
tests/vectores.test.mjs     ← filas T: vectores oficiales (Wycheproof, RFC 4648)
tests/nucleo.test.mjs       ← filas F, R, K, E: formato, texto, clave, caducidad
tests/enlace.test.mjs       ← filas L, X: enlaces reales y entradas aleatorias
tests/humo.mjs              ← filas P: la página en un Chromium real (Playwright)
tests/filas.txt             ← lista exacta de filas que la CI tiene que ejecutar
tests/vectores/             ← tablas congeladas, con su SHA-256
scripts/mutaciones.py       ← 32 mutaciones: cada una tiene que poner la suite en rojo
docs/RONDA-0.md             ← especificación y matriz de tests
docs/DECISIONES.md · BACKLOG.md · PROTOCOLO-REVISION.md
.github/workflows/          ← tests, lista de filas y prueba de humo en cada push
```

El cifrado está separado de la interfaz para que `crypto.js` se pueda revisar sin leer el resto y se pruebe directamente con Node, sin navegador.

---

## Desarrollo

**Ejecutar en local.** Los módulos JavaScript no cargan si abres el archivo con doble clic:

```bash
python3 -m http.server 8000     # sirve la carpeta actual en http://localhost:8000
```

**Tests del núcleo** (Node 20 o superior, sin instalar nada):

```bash
node --test tests/*.test.mjs
```

Cada test empieza por el identificador de su fila en [`docs/RONDA-0.md`](docs/RONDA-0.md). Cubren, entre otras cosas:
- los 126 vectores oficiales de PBKDF2 y AES-GCM (60 + 39, más 27 sobres manipulados que tienen que rechazarse) y los 14 de RFC 4648;
- un descifrador independiente (`node:crypto`) que fija las iteraciones y el AAD;
- la clave con `ñ` escrita en un Mac y tecleada en Android, y con espacios en los extremos;
- enlaces cortados, partidos en varias líneas, en mayúsculas, con `%XX` o con texto detrás;
- sobres fabricados con un texto UTF-8 partido, que tienen que rechazarse;
- 1000 entradas aleatorias que solo pueden dar errores del conjunto cerrado.

**Prueba de la página** en un navegador real:

```bash
npm install --no-save playwright@1.63.0     # instala Playwright sin modificar package.json ni crear lockfile
npx playwright install chromium             # descarga el navegador
node tests/humo.mjs
```

**Mutaciones.** Comprueban que los tests detectan de verdad lo que dicen detectar:

```bash
python3 scripts/mutaciones.py
```

---

## Decisiones técnicas

**Web Crypto API, sin librerías.** El navegador ya trae AES-GCM y PBKDF2. Una librería criptográfica solo añadiría superficie de ataque y otra dependencia de la que fiarse.

**CSP en la propia página.** Parte de `default-src 'none'` y solo permite lo imprescindible. Como no hay estilos ni scripts en línea, no hace falta `'unsafe-inline'`. Con `connect-src 'none'`, que nada salga del navegador lo garantiza el propio navegador.

**Base32 para el enlace.** El fragmento solo usa `[a-z2-7]`, así que llega intacto a través de cualquier app de mensajería, autocorrector o acortador.

**Claves sin caracteres ambiguos.** Sin `0/o` ni `1/l/i`, para poder dictarlas por teléfono. Se generan con muestreo por rechazo, que evita que unos símbolos salgan más que otros.

**Higiene en pantalla.** El texto original se borra del campo al cifrar. El descifrado aparece difuminado, se muestra solo si lo pides y desaparece a los 60 segundos.

---

## Cómo se ha hecho

Lo he hecho con dos IA y un reparto de papeles fijo:

| Quién | Qué hace |
|---|---|
| **Yo** | Decido qué se construye y para qué, elijo cuando hay varias opciones razonables (las 15 decisiones de diseño están anotadas con fecha en `docs/DECISIONES.md`), hago de árbitro cuando las dos IA no coinciden y publico. |
| **Claude** (Anthropic) | Escribe la especificación, el código y los tests, y los ejecuta. |
| **DeepSeek V4.1 Flash** | Audita cada entrega: busca fallos y los clasifica por gravedad, sin proponer arreglos. |

Antes de escribir código se redactó una especificación (`docs/RONDA-0.md`) con qué entradas hay que aceptar, qué cuenta como salida incorrecta y qué test lo demuestra. La auditoría la revisó en dos rondas, y el código en otras dos. Ningún fallo se dio por arreglado sin un test que fallaba antes y pasaba después, y cada arreglo tiene su mutación en `scripts/mutaciones.py`. Las reglas completas están en `docs/PROTOCOLO-REVISION.md`.

---

## Lo que me llevo

- Revisar el plan antes de programar ahorra trabajo. La auditoría de la especificación encontró fallos de diseño, como un error que cambiaba según la longitud del sobre, cuando arreglarlos solo costaba cambiar un párrafo.
- Una auditoría también se equivoca, y cada hallazgo hay que comprobarlo. De los 12 hallazgos de la revisión del código, dos se refutaron con pruebas y otro se arregló de una forma distinta a la propuesta, porque la propuesta devolvía medio sobre en un caso concreto.
- Los fallos más probables no estaban en el cifrado, sino en cosas cotidianas: la misma `ñ` se guarda de forma distinta en un Mac y en Android, y un enlace cortado al copiarlo culpaba a la clave.

---

Licencia [MIT](LICENSE).
