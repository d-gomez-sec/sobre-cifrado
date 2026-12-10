// Ejecutar con: node --test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { enc, dec, toHash, fromLink, b32, ub32, genKey, bits, ALPH, P2 } from '../crypto.js';

const K = 'abcd-efgh-jkmn-pqrs-tuvw';
const code = c => e => e.code === c;

test('ida y vuelta: lo que se cifra se descifra igual (incluye UTF-8)', async () => {
  for (const t of ['x', 'contraseña: ñandú € 🔐', 'a'.repeat(5000)]) {
    assert.equal((await dec(await enc(t, K), K)).text, t);
  }
});

test('clave incorrecta → error "clave"', async () => {
  await assert.rejects(dec(await enc('hola', K), 'otra-clave-distinta'), code('clave'));
});

test('cualquier byte modificado → error (AES-GCM autentica)', async () => {
  const blob = await enc('hola', K);
  const raw = Buffer.from(blob.slice(7), 'base64url');
  for (const i of [0, 20, 30, raw.length - 1]) {
    const m = Buffer.from(raw); m[i] ^= 1;
    await assert.rejects(dec(P2 + m.toString('base64url'), K));
  }
});

test('cambiar el prefijo SOBRE2 → SOBRE1 no permite saltarse la caducidad (AAD)', async () => {
  const blob = await enc('hola', K, 1000);
  await assert.rejects(dec('SOBRE1.' + blob.slice(7), K), code('clave'));
});

test('caducidad: abre antes, falla después', async () => {
  const now = Date.now();
  const blob = await enc('hola', K, 3_600_000, now);
  assert.equal((await dec(blob, K, now + 1000)).text, 'hola');
  await assert.rejects(dec(blob, K, now + 3_600_001), code('caducado'));
});

test('sin caducidad (ttl 0) abre siempre', async () => {
  const blob = await enc('hola', K, 0);
  assert.equal((await dec(blob, K, Date.now() + 10 * 365 * 864e5)).exp, 0);
});

test('relleno: textos de 1 y 50 caracteres producen bloques del mismo tamaño', async () => {
  const a = await enc('x', K), b = await enc('y'.repeat(50), K);
  assert.equal(a.length, b.length);
});

test('dos cifrados del mismo texto son distintos (sal e IV aleatorios)', async () => {
  assert.notEqual(await enc('hola', K), await enc('hola', K));
});

test('compatibilidad con sobres SOBRE1 antiguos', async () => {
  const v1 = 'SOBRE1.r6EIqzMKWpBoKdRWTPrq75JPJm5hL3JXUk54qaTc5_jsepkbK-MOnffI_-PrhpW9Bxm_TJjAvPi-94CiqXE';
  assert.equal((await dec(v1, 'abcdefghijkl-XYZ')).text, 'clave: ñandú 123');
});

test('enlace: el fragmento solo usa [a-z0-9-] y se descifra desde la URL completa', async () => {
  const blob = await enc('hola', K);
  const h = toHash(blob);
  assert.match(h, /^s2-[a-z2-7]+$/);
  const url = 'https://d-gomez-sec.github.io/sobre-cifrado/#' + h;
  assert.equal(fromLink(url), blob);
  assert.equal((await dec(url, K)).text, 'hola');
});

test('base32: ida y vuelta con datos aleatorios de varias longitudes', () => {
  for (let n = 0; n < 70; n++) {
    const d = crypto.getRandomValues(new Uint8Array(n));
    assert.deepEqual(ub32(b32(d)), d);
  }
});

test('entradas basura → error "formato"', async () => {
  for (const s of ['', 'hola', 'SOBRE2.', 'SOBRE2.@@@', 'https://x/#s2-']) {
    await assert.rejects(dec(s, K), code('formato'));
  }
});

test('genKey: formato xxxx-xxxx-xxxx-xxxx-xxxx, alfabeto sin ambigüedades, sin repetir', () => {
  const seen = new Set();
  for (let i = 0; i < 200; i++) {
    const k = genKey();
    assert.match(k, /^([a-z2-9]{4}-){4}[a-z2-9]{4}$/);
    assert.ok([...k.replace(/-/g, '')].every(c => ALPH.includes(c)));
    seen.add(k);
  }
  assert.equal(seen.size, 200);
});

test('bits: estimaciones razonables', () => {
  assert.equal(bits(''), 0);
  assert.equal(bits(genKey()), 99);
  assert.ok(bits('abc') < 20);
  assert.ok(bits('Tr0mb0n!-Azul-Lunes-77') > 90);
});
