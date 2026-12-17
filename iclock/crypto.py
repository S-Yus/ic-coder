"""鍵導出・鍵の包み込みなどの暗号処理。"""
import base64
import hashlib
import hmac
import os
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Argon2id: 64 MiB, 3回, 4並列（PIN総当たりを遅くするための設定）
ARGON2_DEFAULT = {"iterations": 3, "lanes": 4, "memory_cost": 64 * 1024}


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def new_id() -> str:
    return secrets.token_hex(8)


# ---- カード -------------------------------------------------------------

def card_tag(device_secret: bytes, idm: bytes) -> str:
    """登録カードの照合用タグ。IDm そのものは保存しない。"""
    return hmac.new(device_secret, b"iclock-v1 tag" + idm, hashlib.sha256).hexdigest()[:32]


def derive_card_key(pin: str, idm: bytes, device_secret: bytes, salt: bytes, params: dict) -> bytes:
    """PIN を Argon2id でハッシュし、カードIDm と端末秘密を secret として混ぜる。"""
    secret = hmac.new(device_secret, b"iclock-v1 card" + idm, hashlib.sha256).digest()
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=params["iterations"],
        lanes=params["lanes"],
        memory_cost=params["memory_cost"],
        secret=secret,
    )
    return kdf.derive(pin.encode("utf-8"))


def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def open_sealed(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """失敗時は cryptography.exceptions.InvalidTag を送出する。"""
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


# ---- 受取人（カード・復旧キー）の鍵ペア ------------------------------------

def generate_keypair() -> tuple[bytes, bytes]:
    priv = X25519PrivateKey.generate()
    return priv.private_bytes_raw(), priv.public_key().public_bytes_raw()


def public_of(priv_raw: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(priv_raw).public_key().public_bytes_raw()


def _kwk(shared: bytes, epk: bytes, pub: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=epk + pub, info=b"iclock-v1 wrap").derive(shared)


def wrap_dek(dek: bytes, pub_raw: bytes, rid: str) -> dict:
    """ファイル鍵(DEK)を受取人の公開鍵で包む（X25519 + HKDF + AES-GCM）。"""
    eph = X25519PrivateKey.generate()
    epk = eph.public_key().public_bytes_raw()
    shared = eph.exchange(X25519PublicKey.from_public_bytes(pub_raw))
    wdek = AESGCM(_kwk(shared, epk, pub_raw)).encrypt(b"\0" * 12, dek, rid.encode())
    return {"rid": rid, "epk": b64e(epk), "wdek": b64e(wdek)}


def unwrap_dek(slot: dict, priv_raw: bytes) -> bytes:
    priv = X25519PrivateKey.from_private_bytes(priv_raw)
    pub = priv.public_key().public_bytes_raw()
    epk = b64d(slot["epk"])
    shared = priv.exchange(X25519PublicKey.from_public_bytes(epk))
    return AESGCM(_kwk(shared, epk, pub)).decrypt(b"\0" * 12, b64d(slot["wdek"]), slot["rid"].encode())


# ---- 復旧キーの表示形式 ---------------------------------------------------

def format_recovery(priv_raw: bytes) -> str:
    s = base64.b32encode(priv_raw).decode().rstrip("=")
    return "-".join(s[i:i + 4] for i in range(0, len(s), 4))


def parse_recovery(text: str) -> bytes:
    s = "".join(ch for ch in text.upper() if ch.isalnum())
    s += "=" * (-len(s) % 8)
    raw = base64.b32decode(s)
    if len(raw) != 32:
        raise ValueError("復旧キーの長さが正しくありません")
    return raw
