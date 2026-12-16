// Utilidades compartidas por los tests.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { cifrar, descifrar, aEnlace, sellar, derivar, normalizar, b64u, BLOQUE, ITER } from '../crypto.js';

export const K = 'abcd-efgh-jkmn-pqrs-tuvw';
export const PAGINA = 'https://d-gomez-sec.github.io/sobre-cifrado/';
export const hex = h => Uint8Array.from(h.match(/../g) || [], x => parseInt(x, 16));
export const json = f => JSON.parse(readFileSync(new URL('./vectores/' + f, import.meta.url), 'utf8'));

/** Comprueba que la promesa falla con un SobreError del código dado. */
export async function error(p, code) {
  await assert.rejects(p, e => {
    assert.equal(e.name, 'SobreError', `se esperaba SobreError(${code}) y salió ${e.name}: ${e.message}`);
    assert.equal(e.code, code);
    return true;
  });
}

/** Enlace completo a partir de un texto. */
export async function enlace(texto, clave = K, ttl = 0, ahora = Date.now()) {
  return PAGINA + '#' + aEnlace(await cifrar(texto, clave, ttl, ahora));
}

/** Texto de n bytes cuya última línea cae en el bloque k = 1 + floor((12+n-1)/64). */
export const deK = k => 'x'.repeat(64 * k - 12);

/**
 * Fabrica un sobre bien autenticado con el contenido en claro que se quiera
 * (para F6: n incoherente con el relleno). Usa la misma clave y el mismo formato.
 */
export async function fabricar(plano, clave = K) {
  const sal = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const llave = await derivar(normalizar(clave), sal, ITER, 32);
  const sellado = await sellar(llave, iv, new TextEncoder().encode('SOBRE2'), plano);
  const todo = new Uint8Array(28 + sellado.length);
  todo.set(sal, 0); todo.set(iv, 16); todo.set(sellado, 28);
  return BLOQUE + b64u(todo);
}

/** Contenido en claro: caduca · n · texto · relleno, con n elegido a mano. */
export function plano(textoBytes, n, total, caduca = 0) {
  const buf = new Uint8Array(total);
  const dv = new DataView(buf.buffer);
  dv.setBigUint64(0, BigInt(caduca));
  dv.setUint32(8, n);
  buf.set(textoBytes.subarray(0, Math.min(textoBytes.length, total - 12)), 12);
  return buf;
}

export { descifrar, cifrar };
