// Filas L (enlace) y X (robustez).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cifrar, descifrar, aEnlace, deEnlace, ERRORES } from '../crypto.js';
import { K, PAGINA, error, enlace, deK } from './apoyo.mjs';

const abre = async (entrada, texto = 'hola') => assert.equal((await descifrar(entrada, K)).texto, texto);
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';

test('L1 · URL completa, «#s2-…», «s2-…» y bloque SOBRE2. → abren', async () => {
  const b = await cifrar('hola', K), f = aEnlace(b);
  for (const e of [PAGINA + '#' + f, '#' + f, f, b, '  ' + b, '\n' + f]) await abre(e);
});

test('L2 · parámetros u otra ruta delante del # → abre', async () => {
  const f = aEnlace(await cifrar('hola', K));
  await abre(PAGINA + '?utm_source=whatsapp&x=1#' + f);
  await abre('https://otro.ejemplo/ruta/larga/index.html#' + f);
});

test('L3 · salto de línea dentro → abre; espacio dentro → incompleto', async () => {
  const u = await enlace('hola');
  for (const corte of ['\n', '\r\n', '\r']) await abre(u.slice(0, 90) + corte + u.slice(90));
  await error(descifrar(u.slice(0, 90) + ' ' + u.slice(90), K), 'incompleto');
});

test('L3b · enlace o bloque partido en 2 y 3 líneas y seguido de prosa → abre', async () => {
  const b = await cifrar('hola', K), u = PAGINA + '#' + aEnlace(b);
  for (const cola of ['', '\nque tal', '\ngracias!', '\n\nUn saludo']) {
    await abre(u.slice(0, 100) + '\n' + u.slice(100) + cola);
    await abre(u.slice(0, 80) + '\n' + u.slice(80, 150) + '\n' + u.slice(150) + cola);
    await abre(b.slice(0, 60) + '\n' + b.slice(60) + cola);
  }
});

/** Cola de prosa (una sola letra repetida) que lleva la carga a la siguiente longitud válida y canónica. */
function colaQueCompleta(carga, forma) {
  const ancho = forma === 'b32' ? 5 : 6, imposible = c => forma === 'b32' ? [1, 3, 6].includes(c % 8) : c % 4 === 1;
  for (let m = 1; m < 300; m++) {
    const c = carga.length + m, bytes = Math.floor(c * ancho / 8);
    // los bits sobrantes (≤ 4) caben en los ceros finales de «q» (10000) y «Q» (010000)
    if (!imposible(c) && bytes >= 108 && (bytes - 44) % 64 === 0 && (c * ancho) % 8 <= 4) return m;
  }
  throw new Error('no hay cola posible');
}

test('L3c · prosa tras el salto de línea: nunca entra en la carga, aunque complete una longitud válida (A2 y R3-2)', async () => {
  const b = await cifrar('hola', K), u = PAGINA + '#' + aEnlace(b);
  for (const cola of ['\nab', '\nqq', '\nabcdefg']) await abre(u + cola);
  // Cola calculada, no escrita a mano: si cambia el largo del sobre, sigue cayendo en longitud válida.
  const mb32 = colaQueCompleta(aEnlace(b).slice(3), 'b32'), mb64 = colaQueCompleta(b.slice(7), 'b64');
  assert.equal(Math.floor((aEnlace(b).length - 3 + mb32) * 5 / 8), 172, 'la cola base32 debe dar 172 bytes (k = 2)');
  assert.equal(Math.floor((b.length - 7 + mb64) * 6 / 8), 172, 'la cola base64url debe dar 172 bytes (k = 2)');
  await abre(u + '\n' + 'q'.repeat(mb32));                    // 'q' = 16 = 10000: bits sobrantes a 0, canónica
  await abre(u + '\n' + 'q'.repeat(mb32 - 1) + ' fin');
  await abre(b + '\n' + 'Q'.repeat(mb64));
});

test('L3d · sin clave no se elige: aEnlace/deEnlace con más de un candidato → formato; descifrar abre (P1, R3-1)', async () => {
  const b = await cifrar('hola', K), u = PAGINA + '#' + aEnlace(b);
  const cola = '\n' + 'q'.repeat(colaQueCompleta(aEnlace(b).slice(3), 'b32'));
  assert.throws(() => deEnlace(u + cola), e => e.code === 'formato');
  assert.throws(() => aEnlace(b + '\n' + 'Q'.repeat(colaQueCompleta(b.slice(7), 'b64'))), e => e.code === 'formato');
  await abre(u + cola);
  assert.equal(deEnlace(u), b);                                // un solo candidato: ida y vuelta intacta
  // Enlace partido justo en una frontera de 64 bytes: el prefijo también es válido.
  // «El más corto» devolvería medio sobre; descifrar lo abre entero.
  for (let i = 0; i < 64; i++) {
    const t = 'x'.repeat(60), f = aEnlace(await cifrar(t, K)).slice(3);   // 276 caracteres, k = 2
    const prefijo = f.slice(0, 173);
    if ('abcdefghijklmnopqrstuvwxyz234567'.indexOf(prefijo.at(-1)) & 1) continue;   // prefijo no canónico: no hay ambigüedad
    const partido = 's2-' + prefijo + '\n' + f.slice(173);
    assert.throws(() => deEnlace(partido), e => e.code === 'formato');
    assert.equal((await descifrar(partido, K)).texto, t);
    return;
  }
  assert.fail('no salió ningún prefijo canónico en 64 intentos');
});

test('L4 · cortar 1…101 caracteres con k = 1…5 → siempre incompleto (y 1…84 en el bloque)', { timeout: 60000 }, async () => {
  for (let k = 1; k <= 5; k++) {
    const b = await cifrar(deK(k), K), u = PAGINA + '#' + aEnlace(b);
    assert.equal(Buffer.from(b.slice(7), 'base64url').length, 28 + 64 * k + 16);
    for (let c = 1; c <= 101; c++) await error(descifrar(u.slice(0, -c), K), 'incompleto');
    for (let c = 1; c <= 84; c++) await error(descifrar(b.slice(0, -c), K), 'incompleto');
  }
});

test('L5 · base32 no canónico (bit sobrante a 1) → formato', async () => {
  const f = aEnlace(await cifrar('hola', K));                     // k = 1: 173 caracteres, 1 bit sobrante
  const i = B32.indexOf(f.at(-1));
  assert.equal(i & 1, 0, 'la forma canónica tiene el bit sobrante a 0');
  await error(descifrar(f.slice(0, -1) + B32[i | 1], K), 'formato');
});

test('L6 · restos imposibles (base32 1, 3, 6 mód. 8; base64url 1 mód. 4) → incompleto', async () => {
  const b = await cifrar('hola', K), f = aEnlace(b);              // 3 + 173 caracteres: resto 5
  for (const extra of ['a', 'aaaa', 'aaaaaa']) {                 // restos 6, 1, 3
    assert.ok([1, 3, 6].includes((f.length - 3 + extra.length) % 8));
    await error(descifrar(f + extra, K), 'incompleto');
  }
  assert.equal((b.length - 7 + 1) % 4, 1);
  await error(descifrar(b + 'A', K), 'incompleto');
});

test('L8 · puntuación o texto tras el enlace → abre', async () => {
  const u = await enlace('hola');
  for (const cola of ['.', ',', ')', '»', '…', '!', ' y más texto', '\tok', '"']) await abre(u + cola);
  await abre('Ábrelo aquí: ' + u + '.');
});

test('L9 · fragmento con %XX → abre; % mal formado → formato', async () => {
  const u = await enlace('hola'), [base, f] = u.split('#');
  const pct = s => [...s].map(c => '%' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
  await abre(base + '#' + pct(f));
  await abre(base + '#%73%32-' + f.slice(3));
  await abre(base + '#' + f.slice(0, 20) + pct(f.slice(20, 40)) + f.slice(40));
  await error(descifrar(base + '#' + f + '%zz', K), 'formato');
  await error(descifrar(base + '#s2-%', K), 'formato');
});

test('L9b · %XX solo dentro del fragmento: «%» en la ruta no rompe; %23 en la ruta no es un marcador (B4 ronda 1, cierra BL-5)', async () => {
  const f = aEnlace(await cifrar('hola', K));
  await abre('https://x.ejemplo/100%/#' + f);
  await abre('https://x.ejemplo/a%zz/b#' + f);
  await abre('https://x.ejemplo/#' + f + ' es 100% seguro');
  await error(descifrar('https://x.ejemplo/a%23' + f, K), 'formato');
  await error(descifrar('https://x.ejemplo/a%23%73%32-' + f.slice(3), K), 'formato');
});

test('L10 · fragmento en mayúsculas → abre', async () => {
  const u = await enlace('hola');
  await abre(u.toUpperCase());
  await abre(u.split('#')[0] + '#' + u.split('#')[1].toUpperCase());
});

test('L11 · enlace + 8/0/1/@ → formato; bloque que termina en 8/9/0/1 → abre; bloque + @/+ → formato', async () => {
  const u = await enlace('hola');
  for (const c of ['8', '9', '0', '1', '@', '+']) await error(descifrar(u + c, K), 'formato');
  const vistos = new Set();
  for (let i = 0; i < 600 && vistos.size < 4; i++) {
    const b = await cifrar('hola', K);
    if ('0189'.includes(b.at(-1)) && !vistos.has(b.at(-1))) { vistos.add(b.at(-1)); await abre(b); }
  }
  assert.equal(vistos.size, 4, 'no salieron bloques acabados en 0, 1, 8 y 9');
  const b = await cifrar('hola', K);
  for (const c of ['@', '+', '/']) await error(descifrar(b + c, K), 'formato');
});

test('X1 · 1000 entradas aleatorias (semilla fija) → solo errores del conjunto cerrado, nunca texto', { timeout: 120000 }, async () => {
  // Generador con semilla fija (mulberry32): un fallo se reproduce igual (C6 ronda 1).
  let semilla = 0x5eb2e;
  const aleatorio = () => { semilla = (semilla + 0x6d2b79f5) | 0; let t = semilla; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const azar = n => Math.floor(aleatorio() * n);
  const de = (alf, n) => Array.from({ length: n }, () => alf[azar(alf.length)]).join('');
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const todo = Array.from({ length: 128 }, (_, i) => String.fromCharCode(i)).join('') + 'ñ€🔐%#';
  const valido = await cifrar('hola', K), fv = aEnlace(valido);
  const generadores = [
    () => de(todo, azar(300)),
    () => '#s2-' + de(B32, azar(600)),
    () => 's2-' + de(B32 + B32.toUpperCase(), azar(600)),
    () => 'SOBRE2.' + de(B64, azar(900)),
    () => PAGINA + '#' + fv.slice(0, azar(fv.length)) + de(todo, azar(5)),
    () => valido.slice(0, azar(valido.length)) + de(todo, azar(5)),
    () => fv + de(todo, 1 + azar(4)),
  ];
  for (let i = 0; i < 1000; i++) {
    const entrada = generadores[i % generadores.length]();
    let r;
    try { r = await descifrar(entrada, K); } catch (e) {
      assert.equal(e.name, 'SobreError', `entrada ${JSON.stringify(entrada)} → ${e}`);
      assert.ok(ERRORES.includes(e.code), `código «${e.code}» fuera del conjunto cerrado`);
      continue;
    }
    // Solo puede abrir si la entrada contiene el sobre válido intacto seguido de algo ignorable.
    assert.equal(r.texto, 'hola', `abrió algo inesperado: ${JSON.stringify(entrada)}`);
  }
});
