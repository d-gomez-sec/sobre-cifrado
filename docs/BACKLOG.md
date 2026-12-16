# Backlog

Notas y huecos que no reabren nada (regla 2). Estado: **abierto** o **cerrado (parche)**.

| id | zona | estado | qué |
|---|---|---|---|
| BL-1 | contrato | abierto | Qué lleva el objeto de error `caducado`. Propuesta: solo `caduca`, que es seguro porque se comprueba después de la etiqueta (E3). (Auditoría R1) |
| BL-2 | contrato | abierto | `ttl` negativo o no entero en `cifrar`. (Auditoría R1) |
| BL-3 | enlace | abierto | Dos sobres pegados en la misma entrada: hoy se usaría el primer marcador. (Auditoría R1) |
| BL-4 | documentación | abierto | §1.1 dice «texto corto» y C-4 admite 2048 bytes: alinear la redacción. (Auditoría R1) |
| BL-5 | enlace | cerrado (parche, ronda 1 de código, L9b) | `decodeURIComponent` sobre toda la entrada: un `%` mal formado en la ruta (`https://x/100%/…#s2-…`) da `formato` aunque el fragmento esté intacto. Fila L9b: `%` mal formado en la ruta → abre; en el fragmento → `formato`. (Auditoría R2-3) |
| BL-6 | formato | cerrado (parche, ronda 1 de código, F6b) | F6 con `n − 1` sobre texto UTF-8 multibyte (`usuario\ncontraseña`): una secuencia partida no tiene salida definida. Fila F6b; lo natural es `formato` (`TextDecoder` con `fatal: true`). (Auditoría R2-4) |
