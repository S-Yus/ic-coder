"""iclock: ICカード + PIN でファイルをロック/解除するツール。"""
import argparse
import getpass
import os
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag

from . import card, config, container, crypto

MIN_PIN = 6
PIN_TRIES = 3


def die(msg: str):
    print(f"エラー: {msg}", file=sys.stderr)
    sys.exit(1)


def ask_new_pin() -> str:
    while True:
        pin = getpass.getpass(f"PIN を設定（{MIN_PIN}文字以上）: ")
        if len(pin) < MIN_PIN:
            print(f"{MIN_PIN}文字以上にしてください。")
            continue
        if getpass.getpass("もう一度入力: ") != pin:
            print("一致しません。")
            continue
        return pin


def collect(paths: list[str], recursive: bool, want_locked: bool) -> list[Path]:
    out = []
    for p in map(Path, paths):
        if p.is_dir():
            if not recursive:
                print(f"スキップ（フォルダ。-r で中身も対象）: {p}")
                continue
            files = (f for f in p.rglob("*") if f.is_file())
        elif p.is_file():
            files = [p]
        else:
            print(f"見つかりません: {p}")
            continue
        for f in files:
            if (f.suffix == container.EXT) == want_locked and not f.name.endswith(".part"):
                out.append(f)
    return out


def unlock_card_key(cfg: dict) -> tuple[str, bytes]:
    """カードをかざして PIN を確認し、(受取人ID, 秘密鍵) を返す。"""
    ds = config.device_secret(cfg)
    idm = card.read_idm()
    tag = crypto.card_tag(ds, idm)
    rec = next((r for r in config.recipients(cfg, "card") if r["tag"] == tag), None)
    if rec is None:
        die("登録されていないカードです")
    print(f"カード: {rec['label']}")
    for i in range(PIN_TRIES):
        pin = getpass.getpass("PIN: ")
        ck = crypto.derive_card_key(pin, idm, ds, crypto.b64d(rec["salt"]), rec["kdf"])
        try:
            return rec["id"], crypto.open_sealed(ck, crypto.b64d(rec["enc_priv"]), rec["id"].encode())
        except InvalidTag:
            print("PIN が違います。")
    die("PIN を規定回数間違えました")


# ---- commands --------------------------------------------------------------

def cmd_init(a):
    if config.exists():
        die(f"すでに初期化済みです: {config.config_path()}")
    cfg = config.new(os.urandom(32))
    priv, pub = crypto.generate_keypair()
    cfg["recipients"].append({"id": crypto.new_id(), "type": "recovery", "label": "復旧キー",
                              "pub": crypto.b64e(pub), "created": time.strftime("%Y-%m-%d")})
    config.save(cfg)
    print(f"初期化しました: {config.config_path()}\n")
    print("=== 復旧キー（カード紛失時・別PCで開くときに必要。紙に控えて安全な場所へ）===")
    print(crypto.format_recovery(priv))
    print("この画面を閉じると二度と表示できません。\n")
    print("次に `iclock enroll --label <名前>` でカードを登録してください。")


def cmd_enroll(a):
    cfg = config.load()
    ds = config.device_secret(cfg)
    idm = card.read_idm()
    tag = crypto.card_tag(ds, idm)
    if any(r.get("tag") == tag for r in cfg["recipients"]):
        die("このカードはすでに登録されています")
    pin = ask_new_pin()
    print("鍵を生成しています…")
    rid = crypto.new_id()
    salt = os.urandom(16)
    params = dict(crypto.ARGON2_DEFAULT)
    ck = crypto.derive_card_key(pin, idm, ds, salt, params)
    priv, pub = crypto.generate_keypair()
    cfg["recipients"].append({
        "id": rid, "type": "card", "label": a.label, "tag": tag,
        "pub": crypto.b64e(pub), "salt": crypto.b64e(salt), "kdf": params,
        "enc_priv": crypto.b64e(crypto.seal(ck, priv, rid.encode())),
        "created": time.strftime("%Y-%m-%d"),
    })
    config.save(cfg)
    print(f"登録しました: {a.label}")
    print("※ これ以前にロックしたファイルは、このカードでは開けません。")


def cmd_cards(a):
    cfg = config.load()
    for r in cfg["recipients"]:
        kind = "カード" if r["type"] == "card" else "復旧キー"
        print(f"{r['id']}  {kind:4}  {r['label']}  ({r.get('created', '')})")


def cmd_remove(a):
    cfg = config.load()
    cards = config.recipients(cfg, "card")
    hit = [r for r in cards if a.name in (r["id"], r["label"])]
    if len(hit) != 1:
        die("該当するカードが1枚に絞れません（`iclock cards` でIDを確認）")
    if len(cards) == 1:
        die("最後の1枚は削除できません")
    cfg["recipients"].remove(hit[0])
    config.save(cfg)
    print(f"削除しました: {hit[0]['label']}（このPCではもうこのカードで開けません）")


def cmd_lock(a):
    cfg = config.load()
    recips = cfg["recipients"]
    if not config.recipients(cfg, "card"):
        die("カードが1枚も登録されていません（iclock enroll）")
    if a.card:
        unlock_card_key(cfg)  # 本人確認だけ行う
    ok = 0
    for f in collect(a.paths, a.recursive, want_locked=False):
        try:
            out = container.lock_file(f, recips, hide_name=a.hide_name, keep=a.keep)
            print(f"ロック: {f} -> {out.name}")
            ok += 1
        except (container.ContainerError, OSError) as e:
            print(f"失敗: {f}: {e}", file=sys.stderr)
    print(f"{ok} 件ロックしました。")


def cmd_unlock(a):
    files = collect(a.paths, a.recursive, want_locked=True)
    if not files:
        die("対象の .iclock ファイルがありません")
    if a.recovery:
        try:
            priv = crypto.parse_recovery(getpass.getpass("復旧キー: "))
        except ValueError as e:
            die(str(e))
    else:
        _, priv = unlock_card_key(config.load())
    ok = 0
    for f in files:
        try:
            out = container.unlock_file(f, priv, force=a.force, keep=a.keep)
            print(f"解除: {f.name} -> {out}")
            ok += 1
        except (container.ContainerError, OSError) as e:
            print(f"失敗: {f}: {e}", file=sys.stderr)
    print(f"{ok} 件解除しました。")


def cmd_toggle(a):
    """`iclock <パス>...`: ロックされていなければロック、されていれば解除。"""
    to_lock, to_unlock = [], []
    for raw in a.paths:
        p = Path(raw)
        locked_twin = p.with_name(p.name + container.EXT)
        if p.is_dir():
            files = [f for f in p.rglob("*") if f.is_file() and not f.name.endswith(".part")]
            plain = [f for f in files if f.suffix != container.EXT]
            # 未ロックのファイルが1つでもあればロック（安全側）、全部ロック済みなら解除
            (to_lock if plain else to_unlock).extend(plain or files)
        elif p.is_file():
            (to_unlock if p.suffix == container.EXT else to_lock).append(p)
        elif locked_twin.is_file():  # 元の名前で指定された
            to_unlock.append(locked_twin)
        else:
            print(f"見つかりません: {p}")
    if not to_lock and not to_unlock:
        die("対象のファイルがありません")
    if to_lock:
        cmd_lock(argparse.Namespace(paths=[str(f) for f in to_lock], recursive=False,
                                    keep=False, hide_name=False, card=False))
    if to_unlock:
        cmd_unlock(argparse.Namespace(paths=[str(f) for f in to_unlock], recursive=False,
                                      force=False, keep=False, recovery=False))


def cmd_read_card(a):
    print("IDm:", card.read_idm().hex().upper())


def main(argv=None):
    p = argparse.ArgumentParser(prog="iclock", description="ICカード + PIN でファイルをロック/解除")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="初期設定（復旧キーを発行）").set_defaults(fn=cmd_init)

    s = sub.add_parser("enroll", help="カードを登録")
    s.add_argument("--label", required=True)
    s.set_defaults(fn=cmd_enroll)

    sub.add_parser("cards", help="登録済みカードの一覧").set_defaults(fn=cmd_cards)

    s = sub.add_parser("remove-card", help="カードの登録を削除")
    s.add_argument("name", help="ID またはラベル")
    s.set_defaults(fn=cmd_remove)

    s = sub.add_parser("lock", help="ファイルをロック（暗号化）")
    s.add_argument("paths", nargs="+")
    s.add_argument("-r", "--recursive", action="store_true", help="フォルダ内も対象にする")
    s.add_argument("--keep", action="store_true", help="元ファイルを残す")
    s.add_argument("--hide-name", action="store_true", help="暗号化後のファイル名をランダムにする")
    s.add_argument("--card", action="store_true", help="ロック時にもカード+PINを要求する")
    s.set_defaults(fn=cmd_lock)

    s = sub.add_parser("unlock", help="ファイルのロックを解除（復号）")
    s.add_argument("paths", nargs="+")
    s.add_argument("-r", "--recursive", action="store_true")
    s.add_argument("--keep", action="store_true", help=".iclock ファイルを残す")
    s.add_argument("--force", action="store_true", help="同名ファイルを上書き")
    s.add_argument("--recovery", action="store_true", help="カードの代わりに復旧キーで開く")
    s.set_defaults(fn=cmd_unlock)

    sub.add_parser("read-card", help="カードのIDmを表示（動作確認用）").set_defaults(fn=cmd_read_card)

    s = sub.add_parser("toggle", help="ロック/解除を自動で切り替え（`iclock <パス>` と同じ）")
    s.add_argument("paths", nargs="+")
    s.set_defaults(fn=cmd_toggle)

    p.epilog = "かんたん操作: iclock <ファイル/フォルダ>  … ロックされていなければロック、されていれば解除"
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and not argv[0].startswith("-") and argv[0] not in sub.choices:
        argv.insert(0, "toggle")
    a = p.parse_args(argv)
    try:
        a.fn(a)
    except (card.CardError, config.ConfigError, container.ContainerError) as e:
        die(str(e))
    except KeyboardInterrupt:
        die("中断しました")


if __name__ == "__main__":
    main()
