#!/usr/bin/env python3
"""Mutaciones: revertido → rojo → restaurado.

Cada mutación reintroduce un fallo del prototipo o rompe una regla de
docs/RONDA-0.md, ejecuta la fila de la matriz que debe detectarlo y exige
que se ponga en ROJO. Después restaura el archivo. Al final, la suite
completa tiene que estar en verde.

Uso, desde la raíz del repo:   python3 scripts/mutaciones.py
Las filas P necesitan Playwright (ver tests/humo.mjs); sin él se saltan.
Sale con código 1 si alguna mutación sobrevive.
"""
import subprocess, sys, pathlib, shutil

RAIZ = pathlib.Path(__file__).resolve().parent.parent
HUMO = (RAIZ / "node_modules" / "playwright").exists()

# (id, archivo, original, mutado, archivo de test o "humo", patrón de nombre, qué reintroduce)
MUTACIONES = [
    ("M1", "crypto.js", "normalize('NFC').trim()", "trim()", "nucleo", "K2", "clave sin NFC: la ñ del Mac no abre en Android"),
    ("M2", "crypto.js", "normalize('NFC').trim()", "normalize('NFC')", "nucleo", "K3", "clave sin recortar: un espacio final impide abrir"),
    ("M3", "crypto.js", "if (largo(cn) < MIN_CLAVE)", "if (largo(String(clave)) < MIN_CLAVE)", "nucleo", "K5", "medir la clave antes de normalizar (B1)"),
    ("M4", "crypto.js", "const largo = s => [...s].length;", "const largo = s => s.length;", "nucleo", "K5", "medir en unidades UTF-16, no en puntos de código"),
    ("M5", "crypto.js", "if (validos.length === 0) falla('incompleto');", "if (validos.length === 0) validos.push(decod(tramos.join('')));", "enlace", "L4", "enlace cortado → culpa a otra cosa (A1)"),
    ("M6", "crypto.js", ".filter(d => d.sobrante === 0)", "", "enlace", "L5", "aceptar base32 no canónico (C-3)"),
    ("M7", "crypto.js", "for (let j = tramos.length; j >= 1; j--)", "for (let j = tramos.length; j >= tramos.length; j--)", "enlace", "L3b", "la prosa tras un salto de línea entra en la carga (R2-2)"),
    ("M8", "crypto.js", "/[A-Za-z0-9_-]/", "/[A-Za-z2-7]/", "enlace", "L11", "alfabeto base32 también para el bloque SOBRE2. (R2-1)"),
    ("M9", "crypto.js", "if (!CORTE_IGNORABLE.has(linea[k])) falla('formato');", "", "enlace", "L11", "un carácter ajeno pegado se ignora (prototipo)"),
    ("M10", "crypto.js", "forma === 'b32' ? txt.toLowerCase() : txt", "txt", "enlace", "L10", "rechazar mayúsculas (C-15)"),
    ("M11", "crypto.js", "/%[0-9A-Fa-f]{2}/g", "/(?!)/g", "enlace", "L9", "no decodificar %XX (C-14)"),
    ("M12", "crypto.js", " || plano.length !== Math.ceil((12 + n) / 64) * 64", "", "nucleo", "F6", "relleno de 64 o más aceptado: texto cortado sin error (B2)"),
    ("M13", "crypto.js", "if (caduca && ahora > caduca)", "if (caduca && ahora >= caduca)", "nucleo", "E1", "frontera de caducidad (C-7)"),
    ("M14", "crypto.js", "if (tb.length === 0) falla('vacio');", "", "nucleo", "R2", "texto vacío aceptado (C-12)"),
    ("M15", "crypto.js", "if (tb.length > MAX_BYTES) falla('grande');", "if (tb.length > MAX_BYTES + 1) falla('grande');", "nucleo", "R3", "límite de 2048 bytes desplazado (C-4)"),
    ("M16", "crypto.js", "if (x >= LIMITE_MUESTREO) continue;", "", "nucleo", "K7", "módulo directo: claves con sesgo (A2)"),
    ("M17", "crypto.js", "Math.floor(256 / ALFABETO_CLAVE.length) * ALFABETO_CLAVE.length", "238", "nucleo", "K7", "umbral de 34 símbolos (A2)"),
    ("M18", "crypto.js", "'abcdefghjkmnpqrstuvwxyz23456789'", "'abcdefghjkmnopqrstuvwxyz2345678'", "nucleo", "K6", "alfabeto de claves con «o» (A2)"),
    ("M19", "crypto.js", "else if (t.startsWith(BLOQUE))", "else if (/^SOBRE\\d\\./.test(t))", "nucleo", "F3", "aceptar otras versiones de bloque (C-11)"),
    ("M20", "crypto.js", "export const ITER = 600000;", "export const ITER = 1000;", "nucleo", "F8", "bajar las iteraciones de PBKDF2 (C-5)"),
    ("M21", "crypto.js", "const AAD = new TextEncoder().encode('SOBRE2');", "const AAD = new TextEncoder().encode('');", "nucleo", "F8", "quitar el AAD"),
    ("M22", "crypto.js", "falla('caducado', { caduca });", "falla('caducado', { caduca, texto: td.decode(plano) });", "nucleo", "E2", "el error de caducado arrastra el texto"),
    ("M28", "crypto.js", "new TextDecoder('utf-8', { fatal: true })", "new TextDecoder()", "nucleo", "F6b", "UTF-8 partido → U+FFFD sin error (A1 ronda 1)"),
    ("M29", "crypto.js", "catch (e) { if (e.code !== 'clave') throw e; }", "catch (e) { if (e.code !== 'clave') throw e; break; }", "enlace", "L3c", "solo se prueba el candidato más largo (A2 ronda 1)"),
    ("M30", "crypto.js", "  const s = String(entrada);\n  // Pasos 1 y 2", "  const s = sinPorcentajes(String(entrada));\n  // Pasos 1 y 2", "enlace", "L9b", "un %23 de la ruta cuenta como marcador (B4 ronda 1)"),
    ("M31", "crypto.js", "else if (t.startsWith(BLOQUE))", "else if (t.toUpperCase().startsWith(BLOQUE))", "nucleo", "F3b", "prefijo de bloque sin distinguir mayúsculas (B3 ronda 1)"),
    ("M32", "crypto.js", "  if (c.length !== 1) falla('formato');\n", "", "enlace", "L3d", "deEnlace elige un candidato sin autenticarlo (R3-1, P1)"),
    ("M23", "app.js", "$('decOut').textContent = r.texto;", "$('decOut').textContent = r.text;", "humo", None, "la interfaz no muestra el texto descifrado"),
    ("M24", "index.html", "connect-src 'none'", "connect-src *", "humo", None, "CSP que permite peticiones (sin connect-src basta default-src 'none')"),
    ("M25", "app.js", "    $('plain').value = '';\n    say($('encMsg'), `Listo", "    say($('encMsg'), `Listo", "humo", None, "el texto original se queda en el campo tras cifrar"),
    ("M26", "app.js", "WIPE = 60;", "WIPE = 600;", "humo", None, "el texto descifrado no se borra a los 60 s"),
    ("M27", "app.js", "  incompleto: 'Al enlace le falta un trozo", "  incompleto: 'Clave o enlace incorrecto. Al enlace le falta un trozo", "humo", None, "el mensaje de incompleto culpa a la clave (§4.4)"),
]


def ejecutar(test, patron):
    if test == "humo":
        cmd = ["node", "tests/humo.mjs"]
    else:
        cmd = ["node", "--test", "--test-timeout=180000", f"--test-name-pattern=^{patron} ", f"tests/{test}.test.mjs"]
    r = subprocess.run(cmd, cwd=RAIZ, capture_output=True, text=True, timeout=600)
    if test != "humo" and "# tests 0" in r.stdout:
        raise SystemExit(f"el patrón {patron} no encontró ningún test")
    return r.returncode


def main():
    vivas = []
    print(f"{'id':4} {'fila':5} {'resultado':9} qué reintroduce")
    for mid, archivo, orig, mut, test, patron, que in MUTACIONES:
        if test == "humo" and not HUMO:
            print(f"{mid:4} {'P':5} {'saltada':9} {que} (sin Playwright)")
            continue
        ruta = RAIZ / archivo
        copia = ruta.read_text(encoding="utf-8")
        if copia.count(orig) != 1:
            raise SystemExit(f"{mid}: el texto original no aparece exactamente una vez en {archivo}")
        try:
            ruta.write_text(copia.replace(orig, mut), encoding="utf-8")
            rc = ejecutar(test, patron)
        finally:
            ruta.write_text(copia, encoding="utf-8")
        estado = "ROJO" if rc != 0 else "VIVA"
        if rc == 0:
            vivas.append(mid)
        print(f"{mid:4} {patron or 'P':5} {estado:9} {que}")
    print("\nrestaurado: suite completa…", end=" ", flush=True)
    rc = subprocess.run(["node", "--test", "--test-timeout=180000", *map(str, sorted((RAIZ / "tests").glob("*.test.mjs")))],
                        cwd=RAIZ, capture_output=True, text=True).returncode
    rc_humo = ejecutar("humo", None) if HUMO else 0
    print("VERDE" if rc == 0 and rc_humo == 0 else "ROJA")
    if vivas or rc or rc_humo:
        print("mutaciones vivas:", ", ".join(vivas) or "ninguna")
        sys.exit(1)


if __name__ == "__main__":
    main()
