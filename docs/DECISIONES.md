# Decisiones

Criterios vigentes. No se re-litigan (regla 1, carril de criterio; regla 9). Para cambiar uno se añade una entrada nueva, con fecha y motivo.

## 16-12-2026 · Sobre cifrado es la siguiente herramienta y entra con un prototipo previo

Diego elige Sobre cifrado como la herramienta que sigue al kit. A diferencia de lo que pide la regla 0, ya hay código escrito antes de la ronda 0 (commits `ac0c332` y `e188862`, sin publicar). Se acepta con estas condiciones:

- El código existente es un **prototipo**. `docs/RONDA-0.md` manda sobre él, y ninguna parte del prototipo cuenta como cerrada hasta que su fila de la matriz tenga un test.
- La ronda 0 se audita igual que si no hubiera código. Que el prototipo pase o falle una fila no es un argumento sobre la especificación.
- La verdad del núcleo está en tablas fijas (Wycheproof y RFC 4648), que nacen congeladas en `tests/vectores/`.

## 16-12-2026 · Bloque de especificación cerrado

La ronda 0 se cierra tras dos rondas de auditoría (regla 5): 12 hallazgos, de los que 10 se aceptan y 2 se aplazan (BL-5 y BL-6, ambos B). Especificación vigente: `docs/RONDA-0.md` v3. Los hallazgos de código se miden contra ella.

## 16-12-2026 · Criterios C-1 a C-15 de la ronda 0

Diego acepta las 15 propuestas de `docs/RONDA-0.md` §6. Las de C-1, C-4 y C-8 las eligió una a una; las otras 12 como bloque de decisiones técnicas.

- **C-1 Clave:** se normaliza a Unicode NFC y se recortan los espacios de los extremos. Las mayúsculas cuentan.
- **C-2 Enlace pegado:** los saltos de línea se toleran (lectura por líneas, §2 paso 3); un espacio termina la carga.
- **C-3 Codificación no canónica:** se rechaza (`formato`).
- **C-4 Tamaño máximo:** 2048 bytes UTF-8 (unos 2000 caracteres; la `ñ` y las tildes ocupan 2 bytes). Fragmento máximo: 3453 caracteres.
- **C-5 PBKDF2:** 600 000 iteraciones, fijas en SOBRE2; cambiarlas exige SOBRE3.
- **C-6 Longitud mínima de la clave:** 12 puntos de código tras normalizar, comprobado también en el núcleo.
- **C-7 Caducidad:** abre si `ahora ≤ caduca`, con el reloj del receptor y sin margen.
- **C-8 Opciones de caducidad:** 1 h, 24 h (por defecto), 7 días, nunca.
- **C-9 Humo de la página:** Playwright con Chromium en la CI.
- **C-10 Arnés:** no se copia `tests/cargar.js`; sí la CI, el mínimo de tests y el informe JUnit.
- **C-11 SOBRE1:** se elimina.
- **C-12 Texto vacío:** error `vacio` en el núcleo.
- **C-13 Puntuación o texto tras el enlace:** se ignora lo que vaya tras un espacio o tras `. , ; : ! ? ) ] } > " ' » …`.
- **C-14 `%XX`:** se decodifica (con el alcance que fije BL-5).
- **C-15 Mayúsculas en base32:** se aceptan; se genera en minúsculas.

## 16-12-2026 · Interpretaciones de la especificación v3 al implementarla (regla 10)

Donde la especificación no dice nada o se contradice, la implementación elige esto. La auditoría puede impugnarlo en la ronda de código.

1. **F7 frente al paso 4.** F7 dice «bloque vacío → `formato`», pero el paso 4 (A1) dice que todo problema de longitud es `incompleto`. Manda el paso 4: `SOBRE2.` vacío → `incompleto`. F7 se prueba así.
2. **F1 empieza en n = 1.** n = 0 es `vacio` desde C-12.
3. **Línea vacía en el paso 3.** Una línea vacía (o que no empieza por carga) termina la lectura y no aporta tramo. Así, `enlace⏎⏎Un saludo` abre.
4. **`derivar` acepta también bytes**, además de texto. Los vectores de Wycheproof traen contraseñas en hexadecimal que no siempre son UTF-8 válido. `cifrar` y `descifrar` solo le pasan texto normalizado, así que la superficie de uso no cambia.
5. **Fila añadida F8 (C-5).** Ninguna fila fijaba las iteraciones ni el AAD de `cifrar`: T1 prueba `derivar` con las iteraciones de cada vector. F8 abre un sobre con `node:crypto`, una implementación independiente, usando 600 000 iteraciones y el AAD «SOBRE2». Mutaciones M20 y M21.

## 16-12-2026 · Ronda 1 de código: decisiones sobre huecos de la especificación

1. **UTF-8 partido (A1, cierra BL-6).** `descifrar` decodifica con `TextDecoder` en modo `fatal`. Un `n` que parte un carácter multibyte da `formato`, nunca U+FFFD: §4.1 prohíbe devolver un texto parcial sin error. Fila F6b; mutación M28.
2. **Candidatos del paso 3 (respuesta a A2).** Todos los candidatos con longitud válida y forma canónica, del más largo al más corto, se prueban contra GCM con una sola derivación (comparten sal e IV). Abre el primero que se autentica. Así, una línea de prosa de 102 o 103 letras seguidas que completara una longitud válida ya no da `clave`. Fila L3c; mutación M29. **`aEnlace` y `deEnlace` no tienen clave y no pueden elegir:** si hay más de un candidato, dan `formato` (R3-1, propiedad P1 de §2). No se devuelve «el más largo» ni «el más corto», porque cualquiera de los dos puede equivocarse: el más corto devuelve medio sobre cuando el enlace está partido justo en una frontera de 64 bytes (L3d). Fila L3d; mutación M32.
3. **Prefijo de bloque (B3).** `SOBRE2.` distingue mayúsculas. Motivo: base64url distingue mayúsculas, así que un bloque con el prefijo en minúsculas casi seguro trae la carga alterada, y `formato` («comprueba que lo has pegado entero y sin cambios») es el mensaje correcto. Fila F3b; mutación M31.
4. **`%XX` y el marcador (B4, cierra BL-5).** El marcador se busca en el texto tal cual, detrás de un `#` real. `%XX` se decodifica solo dentro del fragmento y solo cuando está bien formado; un `%` mal formado se queda y corta la carga. Un `%23` en la ruta no es un fragmento, y un `%` suelto en la ruta ya no rompe un enlace bueno. Esto sustituye el paso 1 de §2. Fila L9b; mutación M30.
5. **F8 fija el formato.** Las iteraciones y el AAD forman parte de SOBRE2: cambiarlos es un formato nuevo (SOBRE3), no un ajuste. Queda dicho en el comentario de `crypto.js`.
