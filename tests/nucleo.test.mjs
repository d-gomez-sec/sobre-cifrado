// Filas F (formato), R (ida y vuelta), K (clave) y E (caducidad).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cifrar, descifrar, deEnlace, aEnlace, generarClave, derivar, b64u, ALFABETO_CLAVE, ITER } from '../crypto.js';
import { K, error, fabricar, plano } from './apoyo.mjs';

const binario = b => Buffer.from(b.slice(7), 'base64url');
const desdeBinario = buf => 'SOBRE2.' + b64u(new Uint8Array(buf));
const te = new TextEncoder();

// ---------- F · formato ----------
test('F1 · longitud del binario = 28 + 64·k + 16 para n = 1…200 (n = 0 es «vacio», C-12)', { timeout: 120000 }, async () => {
  for (let n = 1; n <= 200; n++) {
    const L = binario(await cifrar('a'.repeat(n), K)).length;
    assert.equal(L, 28 + 64 * Math.ceil((12 + n) / 64) + 16, `n = ${n}`);
  }
});

test('F2 · frontera del relleno: n = 52 → k = 1; n = 53 → k = 2', async () => {
  assert.equal(binario(await cifrar('a'.repeat(52), K)).length, 108);
  assert.equal(binario(await cifrar('a'.repeat(53), K)).length, 172);
});

test('F3 · otra versión o prefijo (SOBRE1., SOBRE3., s3-) → formato, antes de derivar', async () => {
  const b = await cifrar('hola', K);
  const t0 = performance.now(); await derivar('x', new Uint8Array(16), ITER, 32); const pbkdf2 = performance.now() - t0;
  for (const malo of ['SOBRE1.' + b.slice(7), 'SOBRE3.' + b.slice(7), 's3-' + aEnlace(b).slice(3), 'https://x/#s3-' + aEnlace(b).slice(3)]) {
    const t = performance.now();
    await error(descifrar(malo, K), 'formato');
    assert.ok(performance.now() - t < pbkdf2 / 4, `«${malo.slice(0, 8)}…» tardó como si derivara la llave`);
  }
});

test('F4 · dos cifrados del mismo texto: sal, IV y bloque distintos', async () => {
  const a = binario(await cifrar('hola', K)), b = binario(await cifrar('hola', K));
  assert.notDeepEqual(a.subarray(0, 16), b.subarray(0, 16));
  assert.notDeepEqual(a.subarray(16, 28), b.subarray(16, 28));
  assert.notDeepEqual(a, b);
});

test('F5 · un bit cambiado en sal, IV, cifrado o etiqueta → clave', async () => {
  const raw = binario(await cifrar('hola', K));
  for (const [zona, i] of [['sal', 3], ['iv', 20], ['cifrado', 40], ['etiqueta', raw.length - 1]]) {
    const m = Buffer.from(raw); m[i] ^= 1;
    await error(descifrar(desdeBinario(m), K), 'clave');
  }
});

test('F6 · sobre fabricado: n > datos → formato; n − 64 → formato; n − 1 coherente → abre con n − 1', async () => {
  const t100 = te.encode('y'.repeat(100));                             // 12 + 100 → 128 bytes
  await error(descifrar(await fabricar(plano(t100, 200, 128)), K), 'formato');   // n mayor que los datos
  await error(descifrar(await fabricar(plano(t100, 36, 128)), K), 'formato');    // n − 64: relleno de 80
  const t10 = te.encode('0123456789');                                 // 12 + 10 → 64 bytes
  const r = await descifrar(await fabricar(plano(t10, 9, 64)), K);      // n − 1: relleno de 43, válido
  assert.equal(r.texto, '012345678');
});

test('F7 · bloque con «=» o caracteres fuera del alfabeto → formato; bloque vacío → incompleto (paso 4 manda, DECISIONES)', async () => {
  const b = await cifrar('hola', K);
  await error(descifrar(b + '=', K), 'formato');
  await error(descifrar('SOBRE2.@@@@', K), 'formato');
  await error(descifrar('SOBRE2.', K), 'incompleto');
});

test('F8 · formato fijado: un descifrador independiente (node:crypto) con 600 000 iteraciones y AAD «SOBRE2» abre el sobre', async () => {
  const { pbkdf2Sync, createDecipheriv } = await import('node:crypto');
  const clave = ' contraseña-ñ12 ';                                  // con espacios y ñ: ejerce normalizar
  const raw = binario(await cifrar('hola', clave));
  const llave = pbkdf2Sync(Buffer.from(clave.normalize('NFC').trim(), 'utf8'), raw.subarray(0, 16), 600000, 32, 'sha256');
  const d = createDecipheriv('aes-256-gcm', llave, raw.subarray(16, 28));
  d.setAAD(Buffer.from('SOBRE2'));
  d.setAuthTag(raw.subarray(raw.length - 16));
  const p = Buffer.concat([d.update(raw.subarray(28, raw.length - 16)), d.final()]);
  assert.equal(p.readUInt32BE(8), 4);
  assert.equal(p.subarray(12, 16).toString('utf8'), 'hola');
});

test('F6b · n − 1 que parte un carácter UTF-8 multibyte → formato, nunca U+FFFD (A1 ronda 1, cierra BL-6)', async () => {
  const tb = te.encode('contraseña');                                  // la «ñ» ocupa los bytes 8 y 9
  await error(descifrar(await fabricar(plano(tb, 9, 64)), K), 'formato');
  assert.equal((await descifrar(await fabricar(plano(tb, 8, 64)), K)).texto, 'contrase');   // corte limpio: legítimo
});

test('F3b · prefijo de bloque en minúsculas («sobre2.») → formato (DECISIONES, B3 ronda 1)', async () => {
  const b = await cifrar('hola', K);
  await error(descifrar('sobre2.' + b.slice(7), K), 'formato');
  await error(descifrar('Sobre2.' + b.slice(7), K), 'formato');
});

// ---------- R · ida y vuelta ----------
test('R1 · ASCII, UTF-8 con ñ y €, emoji y saltos de línea: sale idéntico', async () => {
  for (const t of ['usuario: diego', 'contraseña: 5€ñÑáü', 'llave 🔐👍🏽', 'línea 1\nlínea 2\r\nlínea 3']) {
    assert.equal((await descifrar(await cifrar(t, K), K)).texto, t);
  }
});

test('R2 · texto vacío → vacio', async () => {
  await error(cifrar('', K), 'vacio');
});

test('R3 · 2048 bytes cifra; 2049 → grande (también con caracteres de 2 bytes)', async () => {
  await cifrar('a'.repeat(2048), K);
  await cifrar('ñ'.repeat(1024), K);
  await error(cifrar('a'.repeat(2049), K), 'grande');
  await error(cifrar('ñ'.repeat(1024) + 'a', K), 'grande');
});

test('R3 · orden de errores de cifrar: vacio antes que clave-corta; grande antes que clave-corta (R2-6)', async () => {
  await error(cifrar('', 'corta'), 'vacio');
  await error(cifrar('a'.repeat(2049), 'corta'), 'grande');
});

test('R4 · 2048 bytes → sobre de 2156 bytes y fragmento de 3453 caracteres', async () => {
  const b = await cifrar('a'.repeat(2048), K);
  assert.equal(binario(b).length, 2156);
  assert.equal(aEnlace(b).length, 3453);
});

// ---------- K · clave ----------
test('K1 · clave distinta → clave', async () => {
  await error(descifrar(await cifrar('hola', K), 'otra-clave-distinta'), 'clave');
});

test('K2 · «contraseña» en NFC al cifrar y en NFD al abrir → abre (y al revés)', async () => {
  const nfc = 'contraseña-12'.normalize('NFC'), nfd = 'contraseña-12'.normalize('NFD');
  assert.notEqual(nfc, nfd);
  assert.equal((await descifrar(await cifrar('x', nfc), nfd)).texto, 'x');
  assert.equal((await descifrar(await cifrar('x', nfd), nfc)).texto, 'x');
});

test('K3 · espacios o tabuladores en los extremos de la clave → abre', async () => {
  const b = await cifrar('x', K);
  for (const c of [' ' + K, K + ' ', '  ' + K + '\t', '\n' + K]) assert.equal((await descifrar(b, c)).texto, 'x');
  assert.equal((await descifrar(await cifrar('x', ' ' + K + ' '), K)).texto, 'x');
});

test('K4 · una mayúscula cambiada → clave', async () => {
  await error(descifrar(await cifrar('x', K), 'A' + K.slice(1)), 'clave');
});

test('K5 · longitud mínima: normalizar y después medir, en puntos de código', async () => {
  await error(cifrar('x', 'a'.repeat(11)), 'clave-corta');
  await cifrar('x', 'a'.repeat(12));
  await error(cifrar('x', ' ' + 'a'.repeat(11) + ' '), 'clave-corta');   // 13 sin normalizar
  await cifrar('x', ' ' + 'a'.repeat(12) + ' ');
  await cifrar('x', 'a'.repeat(11) + '🔐');                              // 12 puntos, 13 unidades UTF-16
  await error(cifrar('x', 'a'.repeat(10) + '🔐'), 'clave-corta');         // 11 puntos, 12 unidades UTF-16
});

test('K6 · generarClave: 10 000 claves con el alfabeto exacto de 31 símbolos', () => {
  const re = /^([a-hjkmnp-z2-9]{4}-){4}[a-hjkmnp-z2-9]{4}$/;
  assert.equal(ALFABETO_CLAVE.length, 31);
  const vistos = new Set();
  for (let i = 0; i < 10000; i++) {
    const k = generarClave();
    assert.match(k, re);
    for (const c of k.replace(/-/g, '')) vistos.add(c);
  }
  assert.equal(vistos.size, 31, 'en 10 000 claves deberían salir los 31 símbolos');
  for (const c of 'ilo01') assert.ok(!vistos.has(c), `apareció «${c}»`);
});

test('K7 · muestreo sin sesgo: 247 se usa («9»), de 248 a 255 se descartan', () => {
  const fuente = seq => { let i = 0; return () => Uint8Array.of(seq[i++] ?? 0); };
  assert.equal(generarClave(fuente([247]))[0], '9');
  assert.equal(generarClave(fuente([255, 250, 248, 247]))[0], '9');
  assert.equal(generarClave(fuente([248, 0]))[0], 'a');
  assert.equal(generarClave(fuente([30]))[0], '9');
  assert.equal(generarClave(fuente([31]))[0], 'a');
});

// ---------- E · caducidad ----------
test('E1 · frontera: caduca − 1 y caduca abren; caduca + 1 → caducado', async () => {
  const ahora = 1_800_000_000_000, b = await cifrar('x', K, 1000, ahora), caduca = ahora + 1000;
  assert.equal((await descifrar(b, K, caduca - 1)).caduca, caduca);
  assert.equal((await descifrar(b, K, caduca)).texto, 'x');
  await error(descifrar(b, K, caduca + 1), 'caducado');
});

test('E2 · caducado no lleva el texto, ni en el mensaje ni en ninguna propiedad', async () => {
  const ahora = 1_800_000_000_000, secreto = 'secreto-unico-7Q';
  const b = await cifrar(secreto, K, 1000, ahora);
  try { await descifrar(b, K, ahora + 5000); assert.fail('debía caducar'); }
  catch (e) {
    assert.equal(e.code, 'caducado');
    assert.ok(!JSON.stringify({ ...e, m: e.message, s: String(e) }).includes(secreto));
    assert.deepEqual(Object.keys(e).sort(), ['caduca', 'code', 'name'].sort());
  }
});

test('E3 · caducado con clave incorrecta → clave, no caducado', async () => {
  const ahora = 1_800_000_000_000, b = await cifrar('x', K, 1000, ahora);
  await error(descifrar(b, 'otra-clave-distinta', ahora + 5000), 'clave');
});

test('E4 · ttl = 0 → abre dentro de 100 años', async () => {
  const b = await cifrar('x', K, 0);
  const r = await descifrar(b, K, Date.now() + 100 * 365.25 * 864e5);
  assert.equal(r.caduca, 0);
});
