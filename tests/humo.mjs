// Prueba de humo de la página en un Chromium real (filas P1 a P8, criterio C-9).
// No forma parte de `node --test`: necesita Playwright.
//
// Uso, desde la raíz del repo:
//   npm install --no-save playwright@1.63.0
//   npx playwright install chromium        (en la CI: --with-deps)
//   node tests/humo.mjs
// Sale con código 1 si algo falla.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { chromium } from 'playwright';
import { cifrar, aEnlace } from '../crypto.js';

const RAIZ = new URL('..', import.meta.url).pathname;
const TIPOS = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };
const servidor = createServer(async (req, res) => {
  const ruta = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)).replace(/^(\.\.[/\\])+/, '');
  try {
    const cuerpo = await readFile(join(RAIZ, ruta === '/' ? 'index.html' : ruta));
    res.writeHead(200, { 'content-type': TIPOS[extname(ruta)] || 'text/html' }); res.end(cuerpo);
  } catch { res.writeHead(404); res.end(); }
});
await new Promise(r => servidor.listen(0, '127.0.0.1', r));
const URL_BASE = `http://127.0.0.1:${servidor.address().port}/`;

const fallos = [];
const comprueba = (ok, que) => { console.log((ok ? 'ok    ' : 'FALLO ') + que); if (!ok) fallos.push(que); };
const K = 'abcd-efgh-jkmn-pqrs-tuvw', SECRETO = 'usuario diego / pass Tq7-secreto-ñ';

const navegador = await chromium.launch();
try {
  const ctx = await navegador.newContext();
  const pg = await ctx.newPage();
  const consola = [];
  pg.on('console', m => { if (m.type() === 'error' || /Content Security Policy/.test(m.text())) consola.push(m.text()); });
  pg.on('pageerror', e => consola.push('pageerror: ' + e.message));
  await pg.clock.install();
  await pg.goto(URL_BASE);
  await pg.waitForLoadState('networkidle');

  // P1
  comprueba(consola.length === 0, 'P1 · carga sin errores ni violaciones de CSP' + (consola.length ? ': ' + consola.join(' | ') : ''));

  // P2
  const fetchPropio = await pg.evaluate(() => fetch('/index.html').then(() => 'PERMITIDO', () => 'bloqueado'));
  const fetchFuera = await pg.evaluate(() => fetch('https://example.com').then(() => 'PERMITIDO', () => 'bloqueado'));
  comprueba(fetchPropio === 'bloqueado' && fetchFuera === 'bloqueado', `P2 · fetch bloqueado (propio: ${fetchPropio}, externo: ${fetchFuera})`);
  consola.length = 0;                                           // las violaciones de P2 son esperadas

  // P8 (cifrar): vacio, grande, clave-corta
  const msgEnc = async () => (await pg.textContent('#encMsg')).trim();
  await pg.fill('#k1', K); await pg.fill('#plain', '');
  await pg.click('#doEnc'); await pg.waitForFunction(() => !/Cifrando/.test(document.getElementById('encMsg').textContent));
  comprueba(/Escribe el texto/.test(await msgEnc()), 'P8 · vacio → su mensaje');
  await pg.fill('#plain', 'a'.repeat(2049)); await pg.click('#doEnc');
  await pg.waitForFunction(() => /máximo/.test(document.getElementById('encMsg').textContent));
  comprueba(true, 'P8 · grande → su mensaje');
  await pg.fill('#plain', 'x'); await pg.fill('#k1', 'corta'); await pg.click('#doEnc');
  await pg.waitForFunction(() => /al menos 12/.test(document.getElementById('encMsg').textContent));
  comprueba(true, 'P8 · clave-corta → su mensaje');

  // P3, P4
  await pg.fill('#k1', K); await pg.fill('#plain', SECRETO); await pg.click('#doEnc');
  await pg.waitForFunction(() => document.getElementById('linkOut').textContent.length > 0, null, { timeout: 20000 });
  comprueba((await pg.inputValue('#plain')) === '', 'P3 · tras cifrar, el campo del texto queda vacío');
  const enlace = await pg.textContent('#linkOut');
  const wa = decodeURIComponent(await pg.getAttribute('#wa', 'href'));
  comprueba(wa.includes(enlace) && !wa.includes(SECRETO) && !wa.includes(K) && !wa.includes('Tq7'),
    'P4 · el mensaje de WhatsApp lleva el enlace y no lleva ni el texto ni la clave');

  // P6: el receptor abre el enlace en un contexto limpio
  const rx = await (await navegador.newContext()).newPage();
  const consolaRx = [];
  rx.on('pageerror', e => consolaRx.push(e.message));
  await rx.clock.install();
  await rx.goto(enlace.replace(/^https?:\/\/[^/]+\//, URL_BASE));
  await rx.waitForLoadState('networkidle');
  const enDescifrar = await rx.isVisible('#p-dec');
  const cargado = (await rx.inputValue('#cipher')).includes('#s2-');
  const foco = await rx.evaluate(() => document.activeElement && document.activeElement.id);
  comprueba(enDescifrar && cargado && foco === 'k2', `P6 · abrir #s2-… → pestaña Descifrar, sobre cargado y foco en la clave (foco: ${foco})`);

  // P7: aparece difuminado y se borra a los 60 s
  await rx.fill('#k2', K); await rx.click('#doDec');
  await rx.waitForFunction(() => document.getElementById('decOut').textContent.length > 0, null, { timeout: 20000 });
  const texto = await rx.textContent('#decOut');
  const difuminado = (await rx.getAttribute('#decOut', 'class')).includes('veiled');
  comprueba(texto === SECRETO, 'P7 · el texto descifrado es el original');
  comprueba(difuminado, 'P7 · aparece difuminado');
  await rx.clock.runFor(59_000);
  comprueba((await rx.textContent('#decOut')) === SECRETO, 'P7 · sigue a los 59 s');
  await rx.clock.runFor(2_000);
  comprueba((await rx.textContent('#decOut')) === '', 'P7 · vacío a los 61 s');

  // P5: nada del secreto ni de la clave en la URL ni en el almacenamiento
  for (const [quien, p] of [['emisor', pg], ['receptor', rx]]) {
    const rastro = await p.evaluate(() => {
      const d = [location.href];
      for (const s of [localStorage, sessionStorage]) for (let i = 0; i < s.length; i++) d.push(s.key(i), s.getItem(s.key(i)));
      return d.join('\n');
    });
    comprueba(!rastro.includes(SECRETO) && !rastro.includes('Tq7') && !rastro.includes(K),
      `P5 · ${quien}: ni el texto ni la clave en location, localStorage o sessionStorage`);
  }

  // P8 (descifrar): formato, incompleto, clave, caducado
  const msgDec = async (entrada, clave = K) => {
    await rx.fill('#cipher', entrada); await rx.fill('#k2', clave); await rx.click('#doDec');
    await rx.waitForFunction(() => !/Descifrando/.test(document.getElementById('decMsg').textContent), null, { timeout: 20000 });
    return (await rx.textContent('#decMsg')).trim();
  };
  const m1 = await msgDec('esto no es un sobre');
  comprueba(/no parece un enlace/.test(m1), 'P8 · formato → su mensaje');
  const m2 = await msgDec(enlace.slice(0, -10));
  comprueba(/le falta un trozo/.test(m2) && !/clave/i.test(m2), `P8 · incompleto → su mensaje, sin mencionar la clave («${m2}»)`);
  const m3 = await msgDec(enlace, 'otra-clave-distinta');
  comprueba(/Clave incorrecta/.test(m3), 'P8 · clave → su mensaje');
  const caducado = URL_BASE + '#' + aEnlace(await cifrar('x', K, 1000, Date.now() - 3_600_000));
  const m4 = await msgDec(caducado);
  comprueba(/caducó/.test(m4), 'P8 · caducado → su mensaje');

  comprueba(consolaRx.length === 0 && consola.length === 0,
    'sin errores de JavaScript' + ([...consola, ...consolaRx].length ? ': ' + [...consola, ...consolaRx].join(' | ') : ''));
} finally {
  await navegador.close();
  servidor.close();
}
process.exit(fallos.length ? 1 : 0);
