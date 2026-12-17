"""設定ファイル（登録カード・端末秘密）の読み書き。"""
import json
import os
import sys
from pathlib import Path

from . import dpapi
from .crypto import b64d, b64e


class ConfigError(Exception):
    pass


def config_dir() -> Path:
    if os.environ.get("ICLOCK_HOME"):
        return Path(os.environ["ICLOCK_HOME"])
    if sys.platform == "win32":
        return Path(os.environ["APPDATA"]) / "iclock"
    return Path.home() / ".config" / "iclock"


def config_path() -> Path:
    return config_dir() / "config.json"


def exists() -> bool:
    return config_path().exists()


def new(device_secret: bytes) -> dict:
    return {
        "version": 1,
        "device_secret": b64e(dpapi.protect(device_secret)),
        "device_secret_dpapi": dpapi.AVAILABLE,
        "recipients": [],
    }


def load() -> dict:
    p = config_path()
    if not p.exists():
        raise ConfigError("未初期化です。先に `iclock init` を実行してください。")
    return json.loads(p.read_text(encoding="utf-8"))


def save(cfg: dict) -> None:
    d = config_dir()
    d.mkdir(parents=True, exist_ok=True)
    p = config_path()
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    if sys.platform != "win32":
        os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def device_secret(cfg: dict) -> bytes:
    try:
        return dpapi.unprotect(b64d(cfg["device_secret"]))
    except dpapi.DpapiError as e:
        raise ConfigError("端末秘密を復号できません（別のPC/ユーザーの設定ファイルです）") from e


def recipients(cfg: dict, type_: str | None = None) -> list[dict]:
    return [r for r in cfg["recipients"] if type_ is None or r["type"] == type_]
