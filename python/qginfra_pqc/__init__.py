"""qginfra_pqc: QG Infra's post-quantum toolkit for Python. Same API and key formats as the Go and Node.js libraries.

Built on `cryptography` (ML-KEM, ML-DSA, X25519, AES-GCM). X-Wing (ML-KEM-768 + X25519) follows
draft-connolly-cfrg-xwing-kem; sealing is HPKE base mode (RFC 9180) with HKDF-SHA256 and AES-256-GCM.
Everything runs locally; nothing is sent to QG Infra.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization

__all__ = ["MLKEM768", "MLKEM1024", "XWING", "MLDSA65", "MLDSA87", "generate_kem_key", "public_key_from_private", "encapsulate",
           "decapsulate", "kem_for_public_key", "seal", "open", "generate_signing_key", "sign", "verify",
           "ENVELOPE_HEADER", "ENVELOPE_SEALED", "ENVELOPE_SIGNATURE", "Envelope", "envelope_header", "parse_envelope",
           "seal_envelope", "open_envelope", "verify_envelope", "AgileClient", "agile"]

MLKEM768, MLKEM1024, XWING = "ML-KEM-768", "ML-KEM-1024", "X-Wing"
MLDSA65, MLDSA87 = "ML-DSA-65", "ML-DSA-87"
_XWING_LABEL = b"\\.//^\\"
_KEM = {MLKEM768: (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 64, 1088, 0x0041),
        MLKEM1024: (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 64, 1568, 0x0042)}
_ENC = {MLKEM768: 1088, MLKEM1024: 1568, XWING: 1120}
_KEM_ID = {MLKEM768: 0x0041, MLKEM1024: 0x0042, XWING: 0x647A}
_RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw


def _b(x) -> bytes:
    return x.encode() if isinstance(x, str) else bytes(x or b"")


# ---------- X-Wing ----------
def _xwing_expand(seed: bytes):
    if len(seed) != 32:
        raise ValueError("pqc: X-Wing private key must be 32 bytes")
    exp = hashlib.shake_256(seed).digest(96)
    return mlkem.MLKEM768PrivateKey.from_seed_bytes(exp[:64]), X25519PrivateKey.from_private_bytes(exp[64:])


def _xwing_public(seed: bytes) -> bytes:
    m, x = _xwing_expand(seed)
    return m.public_key().public_bytes_raw() + x.public_key().public_bytes(*_RAW)


def _xwing_combine(ss_m, ss_x, ct_x, pk_x) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _XWING_LABEL).digest()


# ---------- key encapsulation ----------
def generate_kem_key(alg: str = XWING) -> tuple[bytes, bytes]:
    """New KEM key pair (public, private). The private key is a seed: 64 bytes for ML-KEM, 32 for X-Wing."""
    seed = os.urandom(32 if alg == XWING else 64)
    return public_key_from_private(alg, seed), seed


def public_key_from_private(alg: str, private: bytes) -> bytes:
    private = _b(private)
    if alg == XWING:
        return _xwing_public(private)
    if alg not in _KEM:
        raise ValueError(f"pqc: unknown algorithm {alg}")
    return _KEM[alg][0].from_seed_bytes(private).public_key().public_bytes_raw()


def encapsulate(alg: str, public: bytes) -> tuple[bytes, bytes]:
    """Fresh 32-byte shared secret for the key holder, and the ciphertext to send them: (shared_secret, ciphertext)."""
    public = _b(public)
    if alg == XWING:
        if len(public) != 1216:
            raise ValueError("pqc: X-Wing public key must be 1216 bytes")
        pk_m, pk_x = public[:1184], public[1184:]
        eph = X25519PrivateKey.generate()
        ss_x = eph.exchange(X25519PublicKey.from_public_bytes(pk_x))
        ss_m, ct_m = mlkem.MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
        ct_x = eph.public_key().public_bytes(*_RAW)
        return _xwing_combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x
    if alg not in _KEM:
        raise ValueError(f"pqc: unknown algorithm {alg}")
    return _KEM[alg][1].from_public_bytes(public).encapsulate()


def decapsulate(alg: str, private: bytes, ciphertext: bytes) -> bytes:
    private, ciphertext = _b(private), _b(ciphertext)
    if alg == XWING:
        if len(ciphertext) != 1120:
            raise ValueError("pqc: X-Wing ciphertext must be 1120 bytes")
        m, x = _xwing_expand(private)
        ss_m = m.decapsulate(ciphertext[:1088])
        ct_x = ciphertext[1088:]
        ss_x = x.exchange(X25519PublicKey.from_public_bytes(ct_x))
        return _xwing_combine(ss_m, ss_x, ct_x, x.public_key().public_bytes(*_RAW))
    if alg not in _KEM:
        raise ValueError(f"pqc: unknown algorithm {alg}")
    return _KEM[alg][0].from_seed_bytes(private).decapsulate(ciphertext)


def kem_for_public_key(public: bytes) -> str:
    n = len(_b(public))
    return {1216: XWING, 1184: MLKEM768, 1568: MLKEM1024}.get(n) or (_ for _ in ()).throw(ValueError("pqc: unknown public key length"))


# ---------- HPKE base mode (RFC 9180), KDF HKDF-SHA256, AEAD AES-256-GCM ----------
def _schedule(kem_id: int, shared: bytes, info: bytes):
    suite = b"HPKE" + struct.pack(">HHH", kem_id, 0x0001, 0x0002)

    def extract(salt, label, ikm):
        return hmac.new(salt or b"\x00" * 32, b"HPKE-v1" + suite + label + ikm, hashlib.sha256).digest()

    def expand(prk, label, ctx, n):
        lab, t, out, i = struct.pack(">H", n) + b"HPKE-v1" + suite + label + ctx, b"", b"", 1
        while len(out) < n:
            t = hmac.new(prk, t + lab + bytes([i]), hashlib.sha256).digest()
            out, i = out + t, i + 1
        return out[:n]

    ctx = b"\x00" + extract(b"", b"psk_id_hash", b"") + extract(b"", b"info_hash", info)
    secret = extract(shared, b"secret", b"")
    return expand(secret, b"key", ctx, 32), expand(secret, b"base_nonce", ctx, 12)


def seal(public: bytes, plaintext, aad=b"", info=b"") -> bytes:
    """Encrypt to a KEM public key. Output = enc || ciphertext (standard HPKE single-shot)."""
    alg = kem_for_public_key(public)
    shared, enc = encapsulate(alg, public)
    key, nonce = _schedule(_KEM_ID[alg], shared, _b(info))
    return enc + AESGCM(key).encrypt(nonce, _b(plaintext), _b(aad))


def open(alg: str, private: bytes, sealed: bytes, aad=b"", info=b"") -> bytes:  # noqa: A001 (mirrors the other libraries)
    sealed = _b(sealed)
    n = _ENC.get(alg)
    if n is None:
        raise ValueError(f"pqc: unknown algorithm {alg}")
    if len(sealed) < n + 16:
        raise ValueError("pqc: sealed message too short")
    key, nonce = _schedule(_KEM_ID[alg], decapsulate(alg, private, sealed[:n]), _b(info))
    return AESGCM(key).decrypt(nonce, sealed[n:], _b(aad))


# ---------- ML-DSA (pure, empty context); private key = 32-byte seed ----------
_DSA = {MLDSA65: (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey), MLDSA87: (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey)}


def generate_signing_key(alg: str = MLDSA65) -> tuple[bytes, bytes]:
    if alg not in _DSA:
        raise ValueError(f"pqc: unknown algorithm {alg}")
    seed = os.urandom(32)
    return _DSA[alg][0].from_seed_bytes(seed).public_key().public_bytes_raw(), seed


def sign(alg: str, private: bytes, message) -> bytes:
    if alg not in _DSA:
        raise ValueError(f"pqc: unknown algorithm {alg}")
    return _DSA[alg][0].from_seed_bytes(_b(private)).sign(_b(message))


def verify(alg: str, public: bytes, message, signature: bytes) -> bool:
    try:
        _DSA[alg][1].from_public_bytes(_b(public)).verify(_b(signature), _b(message))
        return True
    except Exception:
        return False


# ---------- crypto-agility: key aliases and the QG envelope ----------
# Envelope = 20-byte header || payload. Header: "QGE" | 0x01 format | type (0x01 sealed, 0x02 signature) | algorithm code |
# alias version (uint32 big-endian) | key id (10 bytes = the 20 hex digits of "qgk_..."). Sealed payload = HPKE enc || ct with
# info = header || caller info; signature payload = ML-DSA signature over header || message. Same format in Go and Node.js.
import base64 as _base64  # noqa: E402
import json as _json  # noqa: E402
import re as _re  # noqa: E402
import threading as _threading  # noqa: E402
import time as _time  # noqa: E402
import urllib.error as _uerr  # noqa: E402
import urllib.request as _ureq  # noqa: E402
from dataclasses import dataclass as _dataclass  # noqa: E402

ENVELOPE_HEADER, ENVELOPE_SEALED, ENVELOPE_SIGNATURE = 20, 1, 2
_ALG_CODE = {"xwing": 0x01, "mlkem768": 0x02, "mlkem1024": 0x03, "mldsa65": 0x11, "mldsa87": 0x12}
_ALG_NAME = {"xwing": XWING, "mlkem768": MLKEM768, "mlkem1024": MLKEM1024, "mldsa65": MLDSA65, "mldsa87": MLDSA87}
_CODE_ALG = {v: k for k, v in _ALG_CODE.items()}
_ALIAS_RE = _re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_KEYID_RE = _re.compile(r"^(qgk_)?[0-9a-f]{20}$")


@_dataclass(frozen=True)
class Envelope:
    type: int
    alg: str          # service id: xwing, mlkem768, mlkem1024, mldsa65, mldsa87
    algorithm: str    # SDK name, e.g. "X-Wing"
    version: int
    key_id: str
    header: bytes
    payload: bytes


def envelope_header(type_: int, alg: str, version: int, key_id: str) -> bytes:
    if alg not in _ALG_CODE:
        raise ValueError(f"pqc: unknown algorithm {alg}")
    if not _KEYID_RE.match(key_id):
        raise ValueError("pqc: key id must be qgk_ followed by 20 hex digits")
    return b"QGE" + bytes([1, type_, _ALG_CODE[alg]]) + struct.pack(">I", version) + bytes.fromhex(key_id.removeprefix("qgk_"))


def parse_envelope(envelope: bytes) -> Envelope:
    """Read an envelope header. Does not decrypt or verify."""
    b = _b(envelope)
    if len(b) <= ENVELOPE_HEADER or b[:3] != b"QGE":
        raise ValueError("pqc: not a QG envelope")
    if b[3] != 1:
        raise ValueError(f"pqc: unsupported envelope format {b[3]}")
    t, alg = b[4], _CODE_ALG.get(b[5])
    if alg is None or t not in (ENVELOPE_SEALED, ENVELOPE_SIGNATURE) or (t == ENVELOPE_SEALED) != (b[5] < 0x10):
        raise ValueError("pqc: bad envelope header")
    return Envelope(t, alg, _ALG_NAME[alg], struct.unpack(">I", b[6:10])[0], "qgk_" + b[10:20].hex(), b[:ENVELOPE_HEADER], b[ENVELOPE_HEADER:])


def seal_envelope(current: dict, plaintext, aad=b"", info=b"") -> bytes:
    """Seal locally to one alias version ({"version", "keyId", "alg", "publicKey" (base64 or bytes)}) and return the envelope."""
    pk = current["publicKey"]
    pk = _base64.b64decode(pk) if isinstance(pk, str) else bytes(pk)
    if kem_for_public_key(pk) != _ALG_NAME.get(current["alg"]):
        raise ValueError("pqc: public key does not match the alias algorithm")
    h = envelope_header(ENVELOPE_SEALED, current["alg"], current["version"], current["keyId"])
    return h + seal(pk, plaintext, aad, h + _b(info))


def open_envelope(private: bytes, envelope: bytes, aad=b"", info=b"") -> bytes:
    """Open a sealed envelope with a private key you hold yourself (hosted keys open on the service instead)."""
    e = parse_envelope(envelope)
    if e.type != ENVELOPE_SEALED:
        raise ValueError("pqc: not a sealed envelope")
    return open(e.algorithm, private, e.payload, aad, e.header + _b(info))


def verify_envelope(public: bytes, message, envelope: bytes) -> bool:
    """Verify a signature envelope with a public key you already have."""
    try:
        e = parse_envelope(envelope)
        return e.type == ENVELOPE_SIGNATURE and verify(e.algorithm, public, e.header + _b(message), e.payload)
    except ValueError:
        return False


class AgileClient:
    """Use a hosted key alias: the app names the alias, never an algorithm or key. seal() fetches the alias's current public key
    (cached for ttl seconds), seals locally and adds the envelope header; open/sign/verify call the service, which routes each
    envelope to the version that made it. Rotating the alias needs no code change or redeploy."""

    def __init__(self, token: str, alias: str, base_url: str = "https://qginfra.com", ttl: float = 60.0, timeout: float = 30.0):
        if not token:
            raise ValueError("pqc: agile needs an API token (qga_...)")
        if not _ALIAS_RE.match(alias or ""):
            raise ValueError("pqc: agile needs a valid alias name")
        self.alias, self._token, self._ttl, self._timeout = alias, token, ttl, timeout
        self._root = f"{base_url.rstrip('/')}/api/v1/keys/aliases/{alias}"
        self._cur, self._at, self._lock = None, 0.0, _threading.Lock()

    def _call(self, path: str, body: dict | None = None) -> dict:
        data = _json.dumps(body).encode() if body is not None else None
        req = _ureq.Request(self._root + path, data=data, method="POST" if body is not None else "GET",
                            headers={"Authorization": f"Bearer {self._token}", **({"Content-Type": "application/json"} if body is not None else {})})
        try:
            with _ureq.urlopen(req, timeout=self._timeout) as r:  # noqa: S310 (https base URL chosen by the caller)
                return _json.loads(r.read())
        except _uerr.HTTPError as e:
            try:
                msg = _json.loads(e.read()).get("error") or f"HTTP {e.code}"
            except ValueError:
                msg = f"HTTP {e.code}"
            raise RuntimeError(f"pqc: {msg}") from None

    def current(self, refresh: bool = False) -> dict:
        with self._lock:
            if not refresh and self._cur and _time.monotonic() - self._at < self._ttl:
                return self._cur
            cur = self._call("")["alias"]["current"]
            if not cur.get("publicKey"):
                raise RuntimeError("pqc: the alias's current key has no public key")
            self._cur, self._at = cur, _time.monotonic()
            return cur

    def refresh(self) -> dict:
        return self.current(refresh=True)

    def seal(self, plaintext, aad=b"", info=b"") -> bytes:
        cur = self.current()
        if _ALG_CODE.get(cur["alg"], 0xFF) >= 0x10:
            raise ValueError("pqc: this alias is for signing, not encryption")
        return seal_envelope(cur, plaintext, aad, info)

    def open(self, envelope: bytes, aad=b"", info=b"") -> bytes:  # noqa: A003
        e = _base64.b64encode
        return _base64.b64decode(self._call("/open", {"envelope": e(_b(envelope)).decode(), "aad": e(_b(aad)).decode(), "info": e(_b(info)).decode()})["plaintext"])

    def sign(self, message) -> bytes:
        return _base64.b64decode(self._call("/sign", {"message": _base64.b64encode(_b(message)).decode()})["envelope"])

    def verify(self, message, envelope: bytes) -> bool:
        e = _base64.b64encode
        return self._call("/verify", {"message": e(_b(message)).decode(), "envelope": e(_b(envelope)).decode()}).get("valid") is True


def agile(token: str, alias: str, base_url: str = "https://qginfra.com", ttl: float = 60.0) -> AgileClient:
    return AgileClient(token=token, alias=alias, base_url=base_url, ttl=ttl)
