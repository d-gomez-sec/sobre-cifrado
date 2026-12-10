// sobre-cifrado · interfaz. Toda la criptografía vive en crypto.js.
import { enc, dec, toHash, genKey, bits, HP, P1, P2 } from './crypto.js';

const $ = id => document.getElementById(id);
const WIPE = 60; // segundos que el texto descifrado permanece en pantalla
const PAGES = 'https://d-gomez-sec.github.io/sobre-cifrado/';
const SPELL = { a: 'Antonio', b: 'Barcelona', c: 'Carmen', d: 'Dolores', e: 'Enrique', f: 'Francia', g: 'Gerona', h: 'Historia', j: 'José', k: 'Kilo', m: 'Madrid', n: 'Navarra', p: 'París', q: 'Queso', r: 'Ramón', s: 'Sábado', t: 'Toledo', u: 'Ulises', v: 'Valencia', w: 'Washington', x: 'Xilófono', y: 'Yegua', z: 'Zaragoza', 2: 'dos', 3: 'tres', 4: 'cuatro', 5: 'cinco', 6: 'seis', 7: 'siete', 8: 'ocho', 9: 'nueve' };
const KH = 'Las claves generadas tienen unos 99 bits de entropía y solo usan minúsculas y números sin ambigüedad (sin 0/o, 1/l/i).';

// Los enlaces apuntan a la dirección desde la que se sirve la página (GitHub Pages, un servidor local…).
const baseUrl = () => /^https?:$/.test(location.protocol) ? location.origin + location.pathname : PAGES;
const fmt = ms => new Date(ms).toLocaleString('es-ES', { dateStyle: 'medium', timeStyle: 'short' });
const say = (el, t, cls = '') => { el.textContent = t; el.className = 'msg ' + cls; };

function tab(which) {
  const e = which === 'enc';
  $('t-enc').setAttribute('aria-selected', e);
  $('t-dec').setAttribute('aria-selected', !e);
  $('p-enc').hidden = !e;
  $('p-dec').hidden = e;
}

function meter() {
  const k = $('k1').value, b = bits(k);
  $('bar').style.width = Math.min(100, b) + '%';
  $('kh').textContent = b ? `Aprox. ${b} bits${b < 60 ? ' — débil, alárgala' : b < 90 ? ' — aceptable' : ' — fuerte'}` : KH;
  const ok = k && [...k].every(c => c === '-' || SPELL[c]);
  $('spell').hidden = !ok;
  $('spell').replaceChildren();
  if (!ok) return;
  $('spell').append('Para dictar: ');
  [...k].forEach((c, i) => {
    if (i) $('spell').append(c === '-' || k[i - 1] === '-' ? ' · ' : ', ');
    if (c === '-') { $('spell').append('guion'); return; }
    const b = document.createElement('b'); b.textContent = c;
    $('spell').append(b, ' ' + SPELL[c]);
  });
}

async function copy(txt, el) {
  if (!txt) { say(el, 'No hay nada que copiar.', 'err'); return; }
  try { await navigator.clipboard.writeText(txt); say(el, 'Copiado. El portapapeles lo guarda hasta que copies otra cosa.', 'ok'); }
  catch { say(el, 'No se pudo copiar automáticamente: selecciona el texto y cópialo a mano.', 'err'); }
}

// ---------- borrado automático del texto descifrado ----------
let timer = null;
function wipeDec(msg) {
  clearInterval(timer); timer = null;
  $('decOut').textContent = '';
  $('decOut').classList.add('veiled');
  $('show').disabled = true; $('show').textContent = 'Mostrar';
  if (msg) say($('decMsg'), msg);
}
function startWipe(base) {
  clearInterval(timer);
  let left = WIPE;
  const tick = () => {
    if (left <= 0) { wipeDec('Borrado automáticamente tras 60 s.'); return; }
    say($('decMsg'), `${base} Se borrará en ${left} s.`, 'ok'); left--;
  };
  tick(); timer = setInterval(tick, 1000);
}

// ---------- cifrar ----------
$('doEnc').addEventListener('click', async () => {
  const t = $('plain').value, k = $('k1').value, ttl = +$('ttl').value;
  if (!t) { say($('encMsg'), 'Escribe el texto secreto.', 'err'); return; }
  if (k.length < 12) { say($('encMsg'), 'La clave debe tener al menos 12 caracteres.', 'err'); return; }
  say($('encMsg'), 'Cifrando…');
  try {
    const blob = await enc(t, k, ttl), link = baseUrl() + '#' + toHash(blob);
    $('encOut').textContent = blob;
    $('linkOut').textContent = link;
    $('wa').href = 'https://wa.me/?text=' + encodeURIComponent('Te envío un sobre cifrado. Ábrelo aquí y escribe la clave que te diré por otro canal:\n' + link);
    $('wa').setAttribute('aria-disabled', 'false');
    $('plain').value = '';
    say($('encMsg'), `Listo${ttl ? ', caduca el ' + fmt(Date.now() + ttl) : ''}. He vaciado el texto original. Envía el enlace y di la clave por otro canal.`, 'ok');
  } catch { say($('encMsg'), 'Tu navegador no permite cifrar aquí (hace falta HTTPS o localhost).', 'err'); }
});

// ---------- descifrar ----------
$('doDec').addEventListener('click', async () => {
  const c = $('cipher').value, k = $('k2').value;
  if (!c || !k) { say($('decMsg'), 'Pega el enlace o el bloque y escribe la clave.', 'err'); return; }
  wipeDec(); say($('decMsg'), 'Descifrando…');
  try {
    const r = await dec(c, k);
    $('decOut').textContent = r.text;
    $('show').disabled = false;
    startWipe(`Descifrado${r.exp ? ' (caduca el ' + fmt(r.exp) + ')' : ''}.`);
  } catch (e) {
    const m = {
      formato: 'Eso no parece un enlace o bloque SOBRE completo.',
      caducado: `La clave es correcta, pero este sobre caducó el ${e.exp ? fmt(e.exp) : '?'}. Pide uno nuevo.`,
      clave: 'Clave incorrecta o sobre modificado.',
    };
    say($('decMsg'), m[e.code] || 'No se pudo descifrar.', 'err');
  }
});

// ---------- resto de controles ----------
$('t-enc').addEventListener('click', () => tab('enc'));
$('t-dec').addEventListener('click', () => tab('dec'));
$('k1').addEventListener('input', meter);
$('gen').addEventListener('click', () => { $('k1').value = genKey(); meter(); });
$('show').addEventListener('click', () => {
  const v = $('decOut').classList.toggle('veiled');
  $('show').textContent = v ? 'Mostrar' : 'Ocultar';
});
$('cpEnc').addEventListener('click', () => copy($('encOut').textContent, $('encMsg')));
$('cpLink').addEventListener('click', () => copy($('linkOut').textContent, $('encMsg')));
$('cpDec').addEventListener('click', () => copy($('decOut').textContent, $('decMsg')));
$('clr').addEventListener('click', () => { $('cipher').value = ''; $('k2').value = ''; wipeDec('Borrado.'); });
$('clrEnc').addEventListener('click', () => {
  $('plain').value = ''; $('k1').value = '';
  $('encOut').textContent = ''; $('linkOut').textContent = '';
  $('wa').href = '#'; $('wa').setAttribute('aria-disabled', 'true');
  meter(); say($('encMsg'), 'Borrado.');
});
$('cipher').addEventListener('input', () => {
  const v = $('cipher').value.trim();
  if (v.startsWith(P1) || v.startsWith(P2) || v.includes('#' + HP)) tab('dec');
});

// ---------- abrir un enlace recibido ----------
function readHash() {
  const h = location.hash.slice(1);
  if (!h.startsWith(HP)) return;
  $('cipher').value = location.href;
  wipeDec(); tab('dec');
  say($('decMsg'), 'Sobre recibido. Escribe la clave que te han dicho y pulsa Descifrar.', 'ok');
  $('k2').focus();
}
meter();
readHash();
window.addEventListener('hashchange', readHash);
