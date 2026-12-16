# Decisiones

Criterios vigentes. No se re-litigan (regla 1, carril de criterio; regla 9). Para cambiar uno se añade una entrada nueva, con fecha y motivo.

## 16-12-2026 · Sobre cifrado es la siguiente herramienta y entra con un prototipo previo

Diego elige Sobre cifrado como la herramienta que sigue al kit. A diferencia de lo que pide la regla 0, ya hay código escrito antes de la ronda 0 (commits `ac0c332` y `e188862`, sin publicar). Se acepta con estas condiciones:

- El código existente es un **prototipo**. `docs/RONDA-0.md` manda sobre él, y ninguna parte del prototipo cuenta como cerrada hasta que su fila de la matriz tenga un test.
- La ronda 0 se audita igual que si no hubiera código. Que el prototipo pase o falle una fila no es un argumento sobre la especificación.
- La verdad del núcleo está en tablas fijas (Wycheproof y RFC 4648), que nacen congeladas en `tests/vectores/`.

## 16-12-2026 · Bloque de especificación cerrado

La ronda 0 se cierra tras dos rondas de auditoría (regla 5): 12 hallazgos, de los que 10 se aceptan y 2 se aplazan (BL-5 y BL-6, ambos B). Especificación vigente: `docs/RONDA-0.md` v3. Los hallazgos de código se miden contra ella.

## Pendientes

Los criterios C-1 a C-15 de `docs/RONDA-0.md` §6 esperan decisión de Diego. Al decidirlos, cada uno se convierte en una entrada fechada en este archivo.
