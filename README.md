# Sobre cifrado

[![tests](https://github.com/d-gomez-sec/sobre-cifrado/actions/workflows/tests.yml/badge.svg)](https://github.com/d-gomez-sec/sobre-cifrado/actions/workflows/tests.yml)

**▶ Pruébalo aquí:** https://d-gomez-sec.github.io/sobre-cifrado/

Cifra una contraseña o cualquier dato sensible en tu navegador y envíalo por WhatsApp (o cualquier chat) en **un solo enlace**. Quien lo recibe solo necesita la clave, que se le dice por otro canal.

**Qué resuelve:** evita que las contraseñas queden legibles en el historial del chat, en las copias de seguridad del móvil o en la vista previa de las notificaciones.
**Por qué importa:** WhatsApp cifra el mensaje *mientras viaja*, pero al llegar queda en claro para siempre. Con esta herramienta, lo que queda en el chat es un bloque inútil sin la clave.

![Pantalla principal](docs/pantalla-principal.png)

---

## Cómo se usa

1. Escribe el secreto y pulsa **Generar clave** (sale deletreada para dictarla: «k de Kilo, m de Madrid…»).
2. Elige cuándo caduca y pulsa **Cifrar** → **Enviar por WhatsApp**.
3. **Dicta la clave por teléfono.** Nunca por el mismo chat.
4. La otra persona toca el enlace: la página se abre con el sobre ya cargado, escribe la clave y lo lee. No necesita cuenta ni instalar nada.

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
| **AES-256-GCM** | Cifrado autenticado: si se altera un solo bit del sobre, no se abre. |
| **PBKDF2-SHA256, 600 000 iteraciones** | Convierte la clave en una llave de 256 bits y encarece cada intento de fuerza bruta. 600 000 es la cifra que recomienda OWASP (2023) para PBKDF2-SHA256. |
| **Sal aleatoria (16 B)** | La misma clave produce llaves distintas en cada sobre: no sirven tablas precalculadas. |
| **IV aleatorio (12 B)** | Requisito de GCM: nunca se repite con la misma llave. |
| **AAD `"SOBRE2"`** | El prefijo de versión va autenticado: no se puede degradar un sobre al formato antiguo para saltarse la caducidad. |
| **Relleno a múltiplos de 64 B** | Oculta la longitud exacta del secreto. |
| **Caducidad cifrada** | La fecha va dentro del sobre; modificarla rompe la autenticación. |
| **Fragmento `#` en base32** | El sobre viaja en el enlace sin llegar al servidor en la petición HTTP. |

Formato binario:

```
sal[16] · iv[12] · AES-GCM( caducidad[8] · longitud[4] · texto · relleno ) · etiqueta[16]
```

---

## Modelo de amenazas

| Amenaza | ¿Protege? | Por qué |
|---|---|---|
| Alguien lee el chat, una copia de seguridad o una notificación | ✅ | Solo ve el enlace cifrado; sin la clave es inútil. |
| El enlace se reenvía o se filtra | ✅ | Igual que el anterior. |
| Alguien modifica el sobre por el camino | ✅ | AES-GCM lo detecta y se niega a descifrar. |
| Fuerza bruta contra la clave | ✅ con clave generada | ~99 bits de entropía × 600 000 iteraciones por intento. Con una clave débil elegida a mano, ❌. |
| El servidor que aloja la página (GitHub Pages) | ✅ parcial | No recibe el fragmento `#`. Pero sirve el código: si se manipulara, podría robar claves. Mitigación: código abierto y auditable, sin dependencias. |
| Scripts inyectados o exfiltración desde la página | ✅ | CSP estricta: solo código propio (`script-src 'self'`) y **ninguna conexión** de red (`connect-src 'none'`). |
| La clave viaja por el mismo chat | ❌ | Rompe todo el modelo. Por eso se insiste en otro canal. |
| Móvil desbloqueado, malware o captura de pantalla | ❌ | Fuera del alcance de cualquier herramienta de este tipo. |
| Que el mensaje se pueda leer solo una vez | ❌ | Requiere un servidor que borre el secreto. Esta herramienta no tiene servidor por diseño. |
| Caducidad | ⚠️ blanda | La página se niega a abrir un sobre caducado, pero quien tenga la clave podría modificar el código y abrirlo. |

**Decisión de diseño:** se prefiere *sin servidor* a *un solo uso*. Un servicio de un solo uso (PrivateBin, Yopass) exige confiar en quien opera el servidor y mantenerlo; aquí no hay nada que operar ni nada almacenado que robar. El precio es que el sobre no se autodestruye: hay que borrar el mensaje del chat a mano.

---

## Estructura del repositorio

```
index.html                  ← la página
style.css                   ← estilos
app.js                      ← interfaz (DOM, botones, borrado automático)
crypto.js                   ← todo el cifrado; sin dependencias, sin acceso al DOM
tests/vectores.test.mjs     ← filas T: vectores oficiales (Wycheproof, RFC 4648)
tests/nucleo.test.mjs       ← filas F, R, K, E: formato, texto, clave, caducidad
tests/enlace.test.mjs       ← filas L, X: enlaces reales y entradas aleatorias
tests/humo.mjs              ← filas P: la página en un Chromium real (Playwright)
tests/vectores/             ← tablas congeladas, con su SHA-256
scripts/mutaciones.py       ← 31 mutaciones: cada una debe poner la suite en rojo
docs/RONDA-0.md             ← especificación y matriz de tests
docs/DECISIONES.md · BACKLOG.md · PROTOCOLO-REVISION.md
.github/workflows/          ← tests, mínimos por grupo y humo en cada push
```

El cifrado está separado de la interfaz a propósito: `crypto.js` se puede auditar sin leer el resto y se prueba directamente con Node, sin navegador.

---

## Desarrollo

**Ejecutar en local** (los módulos JavaScript no cargan abriendo el archivo con doble clic):

```bash
python3 -m http.server 8000     # sirve la carpeta actual en http://localhost:8000
```

**Tests del núcleo** (Node 20 o superior, sin instalar nada):

```bash
node --test tests/*.test.mjs
```

Cada test lleva delante el id de su fila en [`docs/RONDA-0.md`](docs/RONDA-0.md). Lo más importante que cubren:
- los **126 vectores oficiales** de PBKDF2 y AES-GCM (60 + 39 + 27 sobres manipulados que deben rechazarse), más los 14 de RFC 4648;
- un descifrador independiente (`node:crypto`) que fija las iteraciones y el AAD;
- la clave con `ñ` escrita en Mac y en Android, y con espacios en los extremos;
- enlaces cortados, partidos en líneas, en mayúsculas, con `%XX` o con texto detrás;
- sobres fabricados con un texto UTF-8 partido, que deben rechazarse;
- 1000 entradas aleatorias que solo pueden dar errores del conjunto cerrado.

**Prueba de la página** en un navegador real:

```bash
npm install --no-save playwright@1.63.0     # instala Playwright sin modificar package.json ni crear lockfile
npx playwright install chromium             # descarga el navegador
node tests/humo.mjs
```

**Mutaciones** (comprueban que los tests detectan de verdad lo que dicen detectar):

```bash
python3 scripts/mutaciones.py
```

---

## Decisiones técnicas

**Web Crypto API, sin librerías.** El navegador ya trae AES-GCM y PBKDF2 implementados y auditados. Añadir una librería criptográfica solo ampliaría la superficie de ataque y la cadena de suministro.

**CSP declarada en la propia página.** `default-src 'none'` y solo se permite lo imprescindible. Como no hay estilos ni scripts en línea, no hace falta `'unsafe-inline'`. `connect-src 'none'` convierte la frase «nada sale del navegador» en una garantía que impone el navegador, no en una promesa.

**Base32 para el enlace.** El fragmento solo usa `[a-z2-7]`: sobrevive a cualquier app de mensajería, autocorrector o acortador sin romperse.

**Alfabeto de claves sin ambigüedades.** Sin `0/o`, `1/l/i`: pensado para dictarse por teléfono. Generación con muestreo por rechazo para no introducir sesgo.

**Higiene en pantalla.** El texto original se vacía tras cifrar; el descifrado aparece difuminado, se muestra a petición y se borra a los 60 segundos.

---

Licencia [MIT](LICENSE).
