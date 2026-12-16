// sobre-cifrado · núcleo criptográfico (sin dependencias, sin DOM, sin red).
// Funciona igual en el navegador y en Node ≥ 20 (Web Crypto API global).
// Especificación: docs/RONDA-0.md v3. Las referencias «§2 paso N» remiten a ella.
//
// Formato SOBRE2 (binario):
//   sal[16] · iv[12] · AES-256-GCM( caduca[8] · n[4] · texto[n] · relleno ) · etiqueta[16]
//   llave = PBKDF2-HMAC-SHA256(normalizar(clave), sal, 600 000, 32) · aad = "SOBRE2"
//   relleno aleatorio hasta que 12 + n + relleno sea múltiplo de 64
//   enlace: <página>#s2-<base32 minúsculas sin «=»> · bloque: SOBRE2.<base64url sin «=»>

// ITER y AAD son parte del formato SOBRE2 (fila F8): cambiarlos no es un ajuste, es un formato nuevo (SOBRE3).
export const ITER = 600000;                       // C-5
export const MAX_BYTES = 2048;                    // C-4
export const MIN_CLAVE = 12;                      // C-6
export const BLOQUE = 'SOBRE2.';
export const MARCA = 's2-';
export const ALFABETO_CLAVE = 'abcdefghjkmnpqrstuvwxyz23456789'; // 31 símbolos, sin i l o 0 1
const LIMITE_MUESTREO = Math.floor(256 / ALFABETO_CLAVE.length) * ALFABETO_CLAVE.length; // 248
const AAD = new TextEncoder().encode('SOBRE2');
const te = new TextEncoder();
const td = new TextDecoder('utf-8', { fatal: true });   // UTF-8 partido → error, no U+FFFD (A1 ronda 1)

export const ERRORES = Object.freeze(['formato', 'incompleto', 'clave', 'caducado', 'vacio', 'grande', 'clave-corta']);

export class SobreError extends Error {
  constructor(code, extra = {}) { super(code); this.name = 'SobreError'; this.code = code; Object.assign(this, extra); }
}
const falla = (code, extra) => { throw new SobreError(code, extra); };

// ---------- normalización de la clave (B1, C-1) ----------
/** NFC y sin espacios en los extremos. Solo la usan cifrar y descifrar. */
export const normalizar = c => String(c).normalize('NFC').trim();
const largo = s => [...s].length;                 // puntos de código, no unidades UTF-16

// ---------- primitivas (para los vectores de prueba) ----------
/** PBKDF2-HMAC-SHA256 sobre la clave TAL CUAL: texto (UTF-8) o bytes. */
export async function derivar(clave, sal, iteraciones, bytes) {
  const raw = typeof clave === 'string' ? te.encode(clave) : clave;
  const base = await crypto.subtle.importKey('raw', raw, 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: sal, iterations: iteraciones, hash: 'SHA-256' }, base, bytes * 8));
}

const llaveGcm = (llave, uso) => crypto.subtle.importKey('raw', llave, 'AES-GCM', false, [uso]);

/** AES-256-GCM: devuelve cifrado ‖ etiqueta(16). */
export async function sellar(llave, iv, aad, datos) {
  const k = await llaveGcm(llave, 'encrypt');
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, k, datos));
}

/** Inverso de sellar. Etiqueta que no cuadra → SobreError('clave'). */
export async function abrir(llave, iv, aad, sellado) {
  const k = await llaveGcm(llave, 'decrypt');
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, k, sellado));
  } catch { return falla('clave'); }
}

// ---------- codificaciones (RFC 4648) ----------
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function codificar(bytes, alfabeto, ancho) {
  let bits = 0, v = 0, o = '';
  const mask = (1 << ancho) - 1;
  for (const x of bytes) {
    v = (v << 8) | x; bits += 8;
    while (bits >= ancho) { o += alfabeto[(v >>> (bits - ancho)) & mask]; bits -= ancho; v &= (1 << bits) - 1; }
  }
  if (bits) o += alfabeto[(v << (ancho - bits)) & mask];
  return o;
}

/** Decodifica sin comprobar longitud ni forma canónica. Devuelve también los bits sobrantes. */
function decodificar(texto, alfabeto, ancho) {
  let bits = 0, v = 0;
  const o = [];
  for (const c of texto) {
    const i = alfabeto.indexOf(c);
    if (i < 0) falla('formato');
    v = (v << ancho) | i; bits += ancho;
    if (bits >= 8) { o.push((v >>> (bits - 8)) & 255); bits -= 8; v &= (1 << bits) - 1; }
  }
  return { bytes: Uint8Array.from(o), sobrante: v };
}

export const b32 = b => codificar(b, B32, 5);
export const b64u = b => codificar(b, B64, 6);

// ---------- relleno y empaquetado ----------
const largoValido = L => L >= 28 + 64 + 16 && (L - 44) % 64 === 0;

function empaquetar(tb, caduca) {
  const n = 12 + tb.length, buf = new Uint8Array(Math.ceil(n / 64) * 64);
  const dv = new DataView(buf.buffer);
  dv.setBigUint64(0, BigInt(caduca));
  dv.setUint32(8, tb.length);
  buf.set(tb, 12);
  if (buf.length > n) crypto.getRandomValues(buf.subarray(n));
  return buf;
}

// ---------- extracción (§2 pasos 1 a 5) ----------
const CORTE_IGNORABLE = new Set([' ', '\t', '.', ',', ';', ':', '!', '?', ')', ']', '}', '>', '"', "'", '»', '…']);
// «s2-» con cualquiera de sus caracteres escrito como %XX (C-14)
const MARCA_RE = '(?:s|%73)(?:2|%32)(?:-|%2d)';
const MARCA_EN_FRAGMENTO = new RegExp('#' + MARCA_RE, 'i');
const MARCA_AL_PRINCIPIO = new RegExp('^' + MARCA_RE, 'i');
// %XX bien formados → su carácter. Un «%» mal formado se queda y corta la carga.
const sinPorcentajes = t => t.replace(/%[0-9A-Fa-f]{2}/g, x => String.fromCharCode(parseInt(x.slice(1), 16)));

/**
 * Pasos 1 a 5. Devuelve los candidatos con longitud válida y forma canónica,
 * del más largo al más corto (paso 3: concatenaciones de las líneas 1…j).
 *
 * PROPIEDAD P1 (§2): ningún camino devuelve un sobre o un texto elegido entre
 * varios candidatos sin que GCM lo haya autenticado. `descifrar` prueba los
 * candidatos contra GCM; `aEnlace` y `deEnlace` no tienen clave y por eso no
 * eligen: si hay más de un candidato, `formato`.
 */
function extraer(entrada) {
  const s = String(entrada);
  // Pasos 1 y 2: el marcador se busca en el texto TAL CUAL, con un «#» real
  // (B4 y BL-5: un %23 o un «%» suelto en la ruta no cuentan). %XX solo dentro del fragmento.
  let forma, resto;
  const t = s.replace(/^\s+/, '');
  const m = MARCA_EN_FRAGMENTO.exec(s);
  if (m) { forma = 'b32'; resto = sinPorcentajes(s.slice(m.index + 1)).slice(3); }
  else if (MARCA_AL_PRINCIPIO.test(t)) { forma = 'b32'; resto = sinPorcentajes(t).slice(3); }
  else if (t.startsWith(BLOQUE)) { forma = 'b64'; resto = t.slice(BLOQUE.length); }
  else falla('formato');
  // Paso 3: carga por líneas
  const enAlfabeto = forma === 'b32' ? /[A-Za-z2-7]/ : /[A-Za-z0-9_-]/;
  const tramos = [];
  for (const linea of resto.split(/\r\n|\r|\n/)) {
    let k = 0;
    while (k < linea.length && enAlfabeto.test(linea[k])) k++;
    if (k === 0 && tramos.length > 0) break;           // línea vacía o que no empieza por carga: fin
    tramos.push(linea.slice(0, k));
    if (k < linea.length) {
      if (!CORTE_IGNORABLE.has(linea[k])) falla('formato');
      break;
    }
  }
  const ancho = forma === 'b32' ? 5 : 6;
  const decod = txt => decodificar(forma === 'b32' ? txt.toLowerCase() : txt, forma === 'b32' ? B32 : B64, ancho);
  const restoImposible = c => forma === 'b32' ? [1, 3, 6].includes(c % 8) : c % 4 === 1;
  const validos = [];
  for (let j = tramos.length; j >= 1; j--) {
    const c = tramos.slice(0, j).join('');
    if (restoImposible(c.length)) continue;
    const d = decod(c);
    if (largoValido(d.bytes.length)) validos.push(d);
  }
  // Paso 4: longitud
  if (validos.length === 0) falla('incompleto');
  // Paso 5: forma canónica (bits sobrantes a 0)
  const candidatos = validos.filter(d => d.sobrante === 0).map(d => d.bytes);
  if (candidatos.length === 0) falla('formato');
  return candidatos;
}

/** Candidato único o `formato`: sin clave no se puede elegir (P1, R3-1). */
function unico(entrada) {
  const c = extraer(entrada);
  if (c.length !== 1) falla('formato');
  return c[0];
}
/** Bloque SOBRE2. → fragmento s2-… */
export const aEnlace = bloque => MARCA + b32(unico(bloque));
/** Enlace, fragmento o bloque → bloque SOBRE2. canónico. */
export const deEnlace = entrada => BLOQUE + b64u(unico(entrada));

// ---------- API ----------
/** Cifra. Errores, en este orden: vacio, grande, clave-corta. ttl en ms (0 = nunca). */
export async function cifrar(texto, clave, ttl = 0, ahora = Date.now()) {
  const tb = te.encode(String(texto));
  if (tb.length === 0) falla('vacio');
  if (tb.length > MAX_BYTES) falla('grande');
  const cn = normalizar(clave);
  if (largo(cn) < MIN_CLAVE) falla('clave-corta');
  const sal = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const llave = await derivar(cn, sal, ITER, 32);
  const sellado = await sellar(llave, iv, AAD, empaquetar(tb, ttl ? ahora + ttl : 0));
  const todo = new Uint8Array(28 + sellado.length);
  todo.set(sal, 0); todo.set(iv, 16); todo.set(sellado, 28);
  return BLOQUE + b64u(todo);
}

/** Descifra un enlace, fragmento o bloque. Errores: formato, incompleto, clave, caducado. */
export async function descifrar(entrada, clave, ahora = Date.now()) {
  const candidatos = extraer(entrada);                                  // pasos 1-5
  // Todos los candidatos empiezan por la misma sal e IV: una sola derivación.
  const llave = await derivar(normalizar(clave), candidatos[0].subarray(0, 16), ITER, 32);
  let plano = null;
  for (const todo of candidatos) {                                      // paso 6
    try { plano = await abrir(llave, todo.subarray(16, 28), AAD, todo.subarray(28)); break; }
    catch (e) { if (e.code !== 'clave') throw e; }
  }
  if (plano === null) falla('clave');
  const dv = new DataView(plano.buffer, plano.byteOffset, plano.byteLength);
  const caduca = Number(dv.getBigUint64(0)), n = dv.getUint32(8);
  if (12 + n > plano.length || plano.length !== Math.ceil((12 + n) / 64) * 64) falla('formato'); // paso 7
  let texto;
  try { texto = td.decode(plano.subarray(12, 12 + n)); } catch { falla('formato'); }  // paso 7: UTF-8 válido
  if (caduca && ahora > caduca) falla('caducado', { caduca });           // paso 8
  return { texto, caduca };
}

// ---------- claves ----------
const azar = n => crypto.getRandomValues(new Uint8Array(n));

/** Clave «xxxx-xxxx-xxxx-xxxx-xxxx»: 20 símbolos de 31 (≈ 99 bits), sin sesgo. */
export function generarClave(aleatorio = azar) {
  let s = '', n = 0;
  while (n < 20) {
    const x = aleatorio(1)[0];
    if (x >= LIMITE_MUESTREO) continue;
    if (n && n % 4 === 0) s += '-';
    s += ALFABETO_CLAVE[x % ALFABETO_CLAVE.length]; n++;
  }
  return s;
}

/** Estimación orientativa de entropía para la interfaz. No detecta palabras ni patrones. */
export function bits(p) {
  p = normalizar(p);
  if (!p) return 0;
  if (/^([a-hjkmnp-z2-9]{4}-){4}[a-hjkmnp-z2-9]{4}$/.test(p)) return 99;
  let pool = 0;
  if (/[a-z]/.test(p)) pool += 26;
  if (/[A-Z]/.test(p)) pool += 26;
  if (/\d/.test(p)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(p)) pool += 33;
  return Math.round(largo(p) * Math.log2(pool || 1));
}
