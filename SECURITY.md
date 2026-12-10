# Política de seguridad

## Informar de una vulnerabilidad

Si encuentras un fallo de seguridad, **no abras un issue público**. Usa la opción
[*Report a vulnerability*](https://github.com/d-gomez-sec/sobre-cifrado/security/advisories/new)
de GitHub (avisos de seguridad privados).

Incluye, si puedes:

- Qué parte se ve afectada (`crypto.js`, `app.js`, la CSP…).
- Pasos para reproducirlo o una prueba de concepto.
- El impacto que crees que tiene.

## Alcance

Dentro del alcance: cualquier forma de leer un secreto sin la clave, debilitar el cifrado,
saltarse la autenticación de AES-GCM, filtrar datos fuera del navegador o ejecutar código
no previsto en la página.

Fuera del alcance (documentado como límite en el [modelo de amenazas](README.md#modelo-de-amenazas)):
la caducidad «blanda», la ausencia de lectura única, el uso de claves débiles elegidas a mano
y los ataques que requieren control del dispositivo.
