// sobre-cifrado · núcleo criptográfico (sin dependencias, sin red).
// Funciona igual en el navegador y en Node ≥ 20 (Web Crypto API global).
//
// Formato SOBRE2 (binario, antes de codificar):
//   sal[16] · iv[12] · AES-256-GCM( caducidad[8] · longitud[4] · texto · relleno ) + etiqueta[16]
//   AAD = "SOBRE2"  → el prefijo queda autenticado.
//   Llave = PBKDF2-SHA256(clave, sal, 600 000 iteraciones) → 256 bits.
//   Relleno hasta múltiplo de 64 bytes → no se filtra la longitud exacta.
// Representaciones:
//   bloque: "SOBRE2." + base64url(binario)
//   enlace: <página>#s2-<base32 minúsculas(binario)>   (solo [a-z2-7], válido en cualquier URL)

export const ITER = 600000;
export const P1 = 'SOBRE1.';
export const P2 = 'SOBRE2.';
export const HP = 's2-';
export const PAD = 64;
export const ALPH = 'abcdefghjkmnpqrstuvwxyz23456789'; // sin 0/o, 1/l/i
const AAD = new TextEncoder().encode('SOBRE2');
const te = new TextEncoder();
const td = new TextDecoder();

export class SobreError extends Error {
  constructor(code, extra = {}) { super(code); this.code = code; Object.assign(this, extra); }
}

// ---------- codificaciones ----------
export const b64u = b => {
  let s = '';
  b.forEach(x => (s += String.fromCharCode(x)));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
export const ub64u = s => {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new SobreError('formato');
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const r = atob(s);
  return Uint8Array.from(r, c => c.charCodeAt(0));
};

const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
export const b32 = b => {
  let bits = 0, v = 0, o = '';
  for (const x of b) {
    v = (v << 8) | x; bits += 8;
    while (bits >= 5) { o += B32[(v >>> (bits - 5)) & 31]; bits -= 5; v &= (1 << bits) - 1; }
  }
  if (bits) o += B32[(v << (5 - bits)) & 31];
  return o;
};
export const ub32 = s => {
  let bits = 0, v = 0;
  const o = [];
  for (const c of s) {
    const i = B32.indexOf(c);
    if (i < 0) throw new SobreError('formato');
    v = (v << 5) | i; bits += 5;
    if (bits >= 8) { o.push((v >>> (bits - 8)) & 255); bits -= 8; v &= (1 << bits) - 1; }
  }
  return Uint8Array.from(o);
};

export const toHash = blob => HP + b32(ub64u(blob.slice(P2.length)));
export const fromLink = s => {
  const m = s.match(/(?:#|^)s2-([a-z2-7]+)/);
  return m ? P2 + b64u(ub32(m[1])) : s;
};

// ---------- cifrado ----------
async function derive(pass, salt) {
  const base = await crypto.subtle.importKey('raw', te.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

function pack(text, exp) {
  const t = te.encode(text), n = 12 + t.length;
  const buf = new Uint8Array(Math.ceil(n / PAD) * PAD);
  const dv = new DataView(buf.buffer);
  dv.setBigUint64(0, BigInt(exp));
  dv.setUint32(8, t.length);
  buf.set(t, 12);
  if (buf.length > n) crypto.getRandomValues(buf.subarray(n));
  return buf;
}

function unpack(buf) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const exp = Number(dv.getBigUint64(0)), len = dv.getUint32(8);
  if (12 + len > buf.length) throw new SobreError('formato');
  return { exp, text: td.decode(buf.subarray(12, 12 + len)) };
}

/** Cifra `text` con `pass`. `ttl` en ms (0 = sin caducidad). Devuelve "SOBRE2.…". */
export async function enc(text, pass, ttl = 0, now = Date.now()) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await derive(pass, salt);
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: AAD }, key, pack(text, ttl ? now + ttl : 0)));
  const all = new Uint8Array(28 + ct.length);
  all.set(salt, 0); all.set(iv, 16); all.set(ct, 28);
  return P2 + b64u(all);
}

/** Descifra un bloque SOBRE1/SOBRE2 o un enlace #s2-. Lanza SobreError('formato'|'clave'|'caducado'). */
export async function dec(input, pass, now = Date.now()) {
  const blob = fromLink(input.trim()).replace(/\s+/g, '');
  const v2 = blob.startsWith(P2);
  if (!v2 && !blob.startsWith(P1)) throw new SobreError('formato');
  const all = ub64u(blob.slice(P2.length));
  if (all.length < 29) throw new SobreError('formato');
  const key = await derive(pass, all.slice(0, 16));
  const p = { name: 'AES-GCM', iv: all.slice(16, 28) };
  if (v2) p.additionalData = AAD;
  let pt;
  try { pt = new Uint8Array(await crypto.subtle.decrypt(p, key, all.slice(28))); }
  catch { throw new SobreError('clave'); }
  if (!v2) return { exp: 0, text: td.decode(pt) };
  const r = unpack(pt);
  if (r.exp && now > r.exp) throw new SobreError('caducado', { exp: r.exp });
  return r;
}

// ---------- claves ----------
/** Clave aleatoria tipo "abcd-efgh-jkmn-pqrs-tuvw": 20 símbolos de 31 ≈ 99 bits. */
export function genKey() {
  let s = '', n = 0;
  const lim = ALPH.length * Math.floor(256 / ALPH.length); // muestreo por rechazo: sin sesgo
  while (n < 20) {
    const x = crypto.getRandomValues(new Uint8Array(1))[0];
    if (x >= lim) continue;
    if (n && n % 4 === 0) s += '-';
    s += ALPH[x % ALPH.length]; n++;
  }
  return s;
}

/** Estimación aproximada de entropía (bits). No detecta palabras ni patrones. */
export function bits(p) {
  if (!p) return 0;
  if (/^([a-z2-9]{4}-){4}[a-z2-9]{4}$/.test(p) && [...p.replace(/-/g, '')].every(c => ALPH.includes(c))) return 99;
  let pool = 0;
  if (/[a-z]/.test(p)) pool += 26;
  if (/[A-Z]/.test(p)) pool += 26;
  if (/\d/.test(p)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(p)) pool += 33;
  return Math.round(p.length * Math.log2(pool || 1));
}
