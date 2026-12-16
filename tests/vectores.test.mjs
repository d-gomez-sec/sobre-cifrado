// Filas T1 a T6: tablas fijas (zona congelada).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { derivar, sellar, abrir, b32, b64u, aEnlace, deEnlace } from '../crypto.js';
import { hex, json, error } from './apoyo.mjs';

const gcm = json('aes_gcm_test.json').testGroups
  .filter(g => g.keySize === 256 && g.ivSize === 96 && g.tagSize === 128)
  .flatMap(g => g.tests);
const validos = gcm.filter(t => t.result === 'valid');
const invalidos = gcm.filter(t => t.result === 'invalid');
const pbkdf2 = json('pbkdf2_hmacsha256_test.json').testGroups.flatMap(g => g.tests);
const rfc = json('rfc4648.json').vectores;

test('T6 · los ficheros congelados no han cambiado (SHA-256 de LEEME.md)', () => {
  const leeme = readFileSync(new URL('./vectores/LEEME.md', import.meta.url), 'utf8');
  for (const f of ['aes_gcm_test.json', 'pbkdf2_hmacsha256_test.json']) {
    const h = createHash('sha256').update(readFileSync(new URL('./vectores/' + f, import.meta.url))).digest('hex');
    assert.ok(leeme.includes(h), `${f}: SHA-256 ${h} no coincide con LEEME.md`);
  }
});

test('T6 · recuento de vectores cargados (60, 39, 27, 7, 7)', () => {
  assert.equal(pbkdf2.length, 60);
  assert.equal(validos.length, 39);
  assert.equal(invalidos.length, 27);
  assert.equal(rfc.length, 7);
  assert.ok(pbkdf2.every(t => t.result === 'valid'));
});

test('T1 · PBKDF2-HMAC-SHA256: 60 vectores de Wycheproof, contraseña tal cual', async () => {
  for (const t of pbkdf2) {
    const dk = await derivar(hex(t.password), hex(t.salt), t.iterationCount, t.dkLen);
    assert.equal(Buffer.from(dk).toString('hex'), t.dk, `tcId ${t.tcId}`);
  }
});

test('T2 · AES-256-GCM: 39 vectores válidos (sellar y abrir)', async () => {
  for (const t of validos) {
    const s = await sellar(hex(t.key), hex(t.iv), hex(t.aad), hex(t.msg));
    assert.equal(Buffer.from(s).toString('hex'), t.ct + t.tag, `tcId ${t.tcId}`);
    const m = await abrir(hex(t.key), hex(t.iv), hex(t.aad), hex(t.ct + t.tag));
    assert.equal(Buffer.from(m).toString('hex'), t.msg, `tcId ${t.tcId}`);
  }
});

test('T3 · AES-256-GCM: 27 vectores inválidos → clave', async () => {
  for (const t of invalidos) {
    await error(abrir(hex(t.key), hex(t.iv), hex(t.aad), hex(t.ct + t.tag)), 'clave');
  }
});

test('T4 · base32 RFC 4648 §10 (minúsculas, sin «=»)', () => {
  const te = new TextEncoder();
  for (const v of rfc) assert.equal(b32(te.encode(v.texto)), v.base32.toLowerCase().replace(/=+$/, ''), JSON.stringify(v.texto));
});

test('T5 · base64url RFC 4648 §10 (sin «=»)', () => {
  const te = new TextEncoder();
  for (const v of rfc) assert.equal(b64u(te.encode(v.texto)), v.base64.replace(/=+$/, ''), JSON.stringify(v.texto));
});

test('T4/T5 · ida y vuelta entre bloque y enlace', async () => {
  const { cifrar } = await import('../crypto.js');
  const b = await cifrar('hola', 'abcd-efgh-jkmn-pqrs-tuvw');
  assert.equal(deEnlace(aEnlace(b)), b);
});
