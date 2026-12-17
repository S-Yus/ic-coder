"""暗号化ファイル (.iclock) の形式。

  MAGIC(8) | u32 header_len | header JSON | u32 meta_len | meta(暗号化) | chunks...

- header: 受取人ごとに包んだファイル鍵(slots)、nonce接頭辞、チャンクサイズ
- meta  : 元のファイル名・更新日時（暗号化済み）
- chunks: 1 MiB ごとの AES-256-GCM。nonce = 接頭辞(7) | 連番(4) | 最終フラグ(1)
MAGIC〜header までを全チャンクの AAD にし、改ざん・切り詰めを検出する。
"""
import hashlib
import json
import os
import secrets
import struct
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import crypto

MAGIC = b"ICLOCK1\n"
EXT = ".iclock"
CHUNK = 1 << 20
_TAG = 16


class ContainerError(Exception):
    pass


class NoAccess(ContainerError):
    pass


def _nonce(np: bytes, i: int, last: bool) -> bytes:
    return np + struct.pack(">I", i) + (b"\x01" if last else b"\x00")


def _meta_nonce(np: bytes) -> bytes:
    return np + b"\xff\xff\xff\xff\x02"


def _encrypt_stream(aead, np, aad, fi, fo, hasher):
    buf = fi.read(CHUNK)
    i = 0
    while True:
        hasher.update(buf)
        nxt = fi.read(CHUNK)
        last = not nxt
        fo.write(aead.encrypt(_nonce(np, i, last), buf, aad))
        if last:
            return
        buf, i = nxt, i + 1


def _decrypt_stream(aead, np, aad, f, sink, chunk):
    size = chunk + _TAG
    buf = f.read(size)
    i = 0
    while True:
        nxt = f.read(size)
        last = not nxt
        try:
            sink(aead.decrypt(_nonce(np, i, last), buf, aad))
        except InvalidTag as e:
            raise ContainerError("ファイルが壊れているか改ざんされています") from e
        if last:
            return
        buf, i = nxt, i + 1


def _read_u32(f) -> int:
    b = f.read(4)
    if len(b) != 4:
        raise ContainerError("ファイルが途中で切れています")
    return struct.unpack(">I", b)[0]


def read_prefix(f):
    if f.read(len(MAGIC)) != MAGIC:
        raise ContainerError("iclock で暗号化されたファイルではありません")
    hlen = _read_u32(f)
    if hlen > 1 << 20:
        raise ContainerError("ヘッダが不正です")
    raw = f.read(hlen)
    aad = MAGIC + struct.pack(">I", hlen) + raw
    header = json.loads(raw)
    if header.get("v") != 1 or not 0 < header.get("chunk", 0) <= 64 << 20:
        raise ContainerError("未対応のファイル形式です")
    meta_ct = f.read(_read_u32(f))
    return header, aad, meta_ct


def lock_file(src: Path, recipients: list[dict], hide_name: bool = False, keep: bool = False) -> Path:
    src = Path(src)
    st = src.stat()
    dek = AESGCM.generate_key(bit_length=256)
    aead = AESGCM(dek)
    np = os.urandom(7)

    slots = [crypto.wrap_dek(dek, crypto.b64d(r["pub"]), r["id"]) for r in recipients]
    raw = json.dumps({"v": 1, "chunk": CHUNK, "np": crypto.b64e(np), "slots": slots},
                     separators=(",", ":")).encode()
    prefix = MAGIC + struct.pack(">I", len(raw)) + raw
    meta = json.dumps({"name": src.name, "mtime": st.st_mtime, "size": st.st_size},
                      ensure_ascii=False).encode()
    meta_ct = aead.encrypt(_meta_nonce(np), meta, prefix)

    out = src.with_name((secrets.token_hex(8) if hide_name else src.name) + EXT)
    if out.exists():
        raise ContainerError(f"出力先がすでにあります: {out}")
    tmp = out.with_name(out.name + ".part")

    try:
        h_src = hashlib.sha256()
        with open(src, "rb") as fi, open(tmp, "wb") as fo:
            fo.write(prefix)
            fo.write(struct.pack(">I", len(meta_ct)))
            fo.write(meta_ct)
            _encrypt_stream(aead, np, prefix, fi, fo, h_src)
            fo.flush()
            os.fsync(fo.fileno())

        # 書き出したファイルを復号し直し、元と一致することを確かめてから置き換える
        h_chk = hashlib.sha256()
        with open(tmp, "rb") as f:
            _, aad, _ = read_prefix(f)
            _decrypt_stream(aead, np, aad, f, h_chk.update, CHUNK)
        if h_src.digest() != h_chk.digest():
            raise ContainerError("暗号化後の検証に失敗しました（元ファイルは残っています）")
        os.replace(tmp, out)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise

    if not keep:
        src.unlink()
    return out


def unlock_file(path: Path, priv_raw: bytes, force: bool = False, keep: bool = False) -> Path:
    path = Path(path)
    with open(path, "rb") as f:
        header, aad, meta_ct = read_prefix(f)
        dek = None
        for slot in header["slots"]:
            try:
                dek = crypto.unwrap_dek(slot, priv_raw)
                break
            except InvalidTag:
                continue
        if dek is None:
            raise NoAccess("このカード/キーでは開けないファイルです")

        aead = AESGCM(dek)
        np = crypto.b64d(header["np"])
        try:
            meta = json.loads(aead.decrypt(_meta_nonce(np), meta_ct, aad))
        except InvalidTag as e:
            raise ContainerError("ファイルが壊れているか改ざんされています") from e

        name = Path(meta["name"]).name
        if name in ("", ".", ".."):
            raise ContainerError("元のファイル名が不正です")
        out = path.with_name(name)
        if out.exists() and not force:
            raise ContainerError(f"復元先がすでにあります: {out}（上書きするなら --force）")
        tmp = out.with_name(out.name + ".part")
        try:
            with open(tmp, "wb") as fo:
                _decrypt_stream(aead, np, aad, f, fo.write, header["chunk"])
                fo.flush()
                os.fsync(fo.fileno())
            os.replace(tmp, out)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    os.utime(out, (meta["mtime"], meta["mtime"]))
    if not keep:
        path.unlink()
    return out
