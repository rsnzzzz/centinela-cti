"""Decodificador para analistas: Base64, hex, URL, XOR, PowerShell, JWT, fechas y detección automática."""

from __future__ import annotations

import base64
import binascii
import codecs
import gzip
import html
import json
import re
import zlib
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, unquote_plus

from . import iocs as ioc_mod


def _to_bytes(data: str | bytes) -> bytes:
    return data.encode("utf-8", "surrogatepass") if isinstance(data, str) else data


def _to_text(data: bytes) -> str:
    for enc in ("utf-8", "utf-16le"):
        try:
            text = data.decode(enc)
            if enc == "utf-16le" and not _printable_ratio(text) > 0.9:
                continue
            return text
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    ok = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return ok / len(text)


# ---------------------------------------------------------------------------
# Operaciones individuales (todas reciben y devuelven bytes)
# ---------------------------------------------------------------------------


def b64_decode(data: bytes) -> bytes:
    s = re.sub(rb"\s+", b"", data)
    s = s.replace(b"-", b"+").replace(b"_", b"/")
    s += b"=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)


def b64_encode(data: bytes) -> bytes:
    return base64.b64encode(data)


def hex_decode(data: bytes) -> bytes:
    s = re.sub(rb"(0x|\\x|[\s:,-])", b"", data)
    return binascii.unhexlify(s)


def hex_encode(data: bytes) -> bytes:
    return binascii.hexlify(data)


def url_decode(data: bytes) -> bytes:
    return unquote_plus(data.decode("latin-1")).encode("latin-1", "replace")


def url_encode(data: bytes) -> bytes:
    return quote(data.decode("latin-1"), safe="").encode()


def html_decode(data: bytes) -> bytes:
    return html.unescape(data.decode("utf-8", "replace")).encode("utf-8")


def rot13(data: bytes) -> bytes:
    return codecs.encode(data.decode("latin-1"), "rot13").encode("latin-1")


def reverse(data: bytes) -> bytes:
    return data[::-1]


def xor(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def decompress(data: bytes) -> bytes:
    for fn in (gzip.decompress, zlib.decompress, lambda d: zlib.decompress(d, -15)):
        try:
            return fn(data)
        except (OSError, zlib.error, EOFError):
            continue
    raise ValueError("No es gzip, zlib ni deflate")


def powershell_decode(data: bytes) -> bytes:
    """Decodifica el valor de -EncodedCommand (Base64 de UTF-16LE)."""
    text = data.decode("latin-1")
    m = re.search(r"-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{8,})", text, re.I)
    payload = m.group(1) if m else text.strip()
    return b64_decode(payload.encode()).decode("utf-16le", "replace").encode("utf-8")


OPERATIONS = {
    "Base64 → texto": b64_decode,
    "Texto → Base64": b64_encode,
    "Hex → texto": hex_decode,
    "Texto → hex": hex_encode,
    "URL decode": url_decode,
    "URL encode": url_encode,
    "Entidades HTML": html_decode,
    "ROT13": rot13,
    "Invertir": reverse,
    "Descomprimir (gzip/zlib)": decompress,
    "PowerShell -EncodedCommand": powershell_decode,
}


def run_recipe(data: str | bytes, steps: list[str], xor_key: str = "") -> str:
    out = _to_bytes(data)
    for step in steps:
        if step == "XOR con clave":
            key = hex_decode(xor_key.encode()) if re.fullmatch(r"(0x)?[0-9a-fA-F]+", xor_key or "") else xor_key.encode()
            out = xor(out, key)
        else:
            out = OPERATIONS[step](out)
    return _to_text(out)


def xor_bruteforce(data: str | bytes, top: int = 5) -> list[tuple[int, float, str]]:
    """Prueba las 255 claves de un byte y devuelve las que dan texto más legible."""
    raw = _to_bytes(data)
    try:
        raw = hex_decode(raw) if re.fullmatch(rb"[0-9a-fA-F\s]+", raw) and len(raw) % 2 == 0 else raw
    except (binascii.Error, ValueError):
        pass
    results = []
    for k in range(1, 256):
        cand = bytes(b ^ k for b in raw)
        text = cand.decode("latin-1")
        score = sum(1 for c in text if c.isalnum() or c in " .,:/-_\n") / max(1, len(text))
        results.append((k, round(score, 3), text))
    results.sort(key=lambda r: r[1], reverse=True)
    return results[:top]


def jwt_decode(token: str) -> dict:
    parts = token.strip().split(".")
    if len(parts) < 2:
        raise ValueError("Un JWT tiene al menos dos partes separadas por puntos")
    header = json.loads(b64_decode(parts[0].encode()))
    payload = json.loads(b64_decode(parts[1].encode()))
    notes = []
    if str(header.get("alg", "")).lower() == "none":
        notes.append("alg = none: el token no está firmado (vulnerable).")
    for claim in ("iat", "nbf", "exp"):
        if isinstance(payload.get(claim), (int, float)):
            payload[f"{claim} (fecha)"] = datetime.fromtimestamp(payload[claim], timezone.utc).isoformat()
    if isinstance(payload.get("exp"), (int, float)) and payload["exp"] < datetime.now(timezone.utc).timestamp():
        notes.append("El token ya expiró.")
    return {"header": header, "payload": payload, "firma presente": len(parts) > 2 and bool(parts[2]), "notas": notes}


def convert_timestamp(value: str) -> dict[str, str]:
    """Interpreta un número como fecha Unix (s/ms), FILETIME de Windows o Chrome/WebKit."""
    v = int(value.strip())
    out = {}

    def fmt(dt: datetime) -> str:
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    win_epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    try:
        if v < 10**11:
            out["Unix (segundos)"] = fmt(epoch + timedelta(seconds=v))
        if 10**11 <= v < 10**14:
            out["Unix (milisegundos)"] = fmt(epoch + timedelta(milliseconds=v))
        if v >= 10**17:
            out["Windows FILETIME"] = fmt(win_epoch + timedelta(microseconds=v / 10))
        if 10**15 <= v < 10**17:
            out["Chrome / WebKit"] = fmt(win_epoch + timedelta(microseconds=v))
    except (OverflowError, ValueError):
        pass
    return out


# ---------------------------------------------------------------------------
# Detección automática ("magia")
# ---------------------------------------------------------------------------


def _looks_b64(s: str) -> bool:
    s = s.strip()
    return len(s) >= 12 and len(s) % 4 in (0, 2, 3) and bool(re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", s))


def _looks_hex(s: str) -> bool:
    t = re.sub(r"(0x|\\x|[\s:])", "", s)
    return len(t) >= 8 and len(t) % 2 == 0 and bool(re.fullmatch(r"[0-9a-fA-F]+", t))


def magic(data: str, max_depth: int = 6) -> list[tuple[str, str]]:
    """Aplica capas de decodificación mientras el resultado sea más legible.

    Devuelve la lista de pasos (operación, resultado). Útil para comandos ofuscados
    en varias capas (p. ej. Base64 → gzip → PowerShell).
    """
    steps: list[tuple[str, str]] = []
    current = data.strip()
    for _ in range(max_depth):
        candidates: list[tuple[str, bytes]] = []
        if re.search(r"-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{16,}", current, re.I):
            try:
                candidates.append(("PowerShell -EncodedCommand", powershell_decode(current.encode())))
            except (binascii.Error, ValueError):
                pass
        if _looks_hex(current):
            try:
                candidates.append(("Hex → texto", hex_decode(current.encode())))
            except (binascii.Error, ValueError):
                pass
        if _looks_b64(current):
            try:
                candidates.append(("Base64 → texto", b64_decode(current.encode())))
            except (binascii.Error, ValueError):
                pass
        if "%" in current and re.search(r"%[0-9a-fA-F]{2}", current):
            candidates.append(("URL decode", url_decode(current.encode("latin-1", "replace"))))
        if re.search(r"&(#\d+|#x[0-9a-f]+|[a-z]+);", current, re.I):
            candidates.append(("Entidades HTML", html_decode(current.encode())))

        best = None
        for op, out in candidates:
            try:
                out = decompress(out)
                op += " + descompresión"
            except ValueError:
                pass
            text = _to_text(out)
            if text and text != current and _printable_ratio(text) > 0.85:
                best = (op, text)
                break
        if not best:
            break
        steps.append(best)
        current = best[1]
    return steps


def iocs_in(text: str) -> list[ioc_mod.IOC]:
    return ioc_mod.extract(text)
