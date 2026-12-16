# Vectores de prueba (zona congelada)

Volcados de tablas externas. Nacen congelados (regla 0, excepción de volcado): su verdad está en el fichero de origen, no en una opinión. **No se editan a mano.** Para actualizarlos, se vuelven a copiar del origen y se anota el nuevo commit y el nuevo SHA-256.

| Fichero | Origen | Versión | SHA-256 |
|---|---|---|---|
| `aes_gcm_test.json` | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1/` | commit `cb2308fa39a7451e03405ef4796d62dc9924d82d` (14-12-2026) | `985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7` |
| `pbkdf2_hmacsha256_test.json` | ídem | ídem | `1bf37af2cefe40c829ee9ecebb3505bb6424be8824bc97aa3e1c2076e860d192` |
| `rfc4648.json` | RFC 4648, §10 | — | — |

Wycheproof se distribuye con licencia Apache 2.0.

De `aes_gcm_test.json` solo se usan los grupos con llave de 256 bits, IV de 96 y etiqueta de 128: 39 vectores válidos y 27 inválidos. Los tests comprueban esos recuentos (fila T6 de `docs/RONDA-0.md`).
