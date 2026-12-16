#!/usr/bin/env python3
"""
card_dump.py — ICカード（学生証など）から読める情報をできるだけ取得する

RC-S300 (PaSoRi 4.0) などの PC/SC リーダー用。FeliCa カードの場合は
RC-S300 の透過通信を使って FeliCa コマンドを直接送り、次を取得します:

  - IDm / PMm（システムごと）
  - 搭載システムコード一覧
  - 全エリア・サービスコード一覧（属性つき）
  - 暗号化なしで読めるサービスの全ブロック（HEX / ASCII / Shift_JIS 表示）

FeliCa 以外のカードは ATR・UID・ヒストリカルバイトを表示します。
読み取り専用のコマンドだけを使い、カードへの書き込みはしません。

使い方:
  python3 card_dump.py                  # 1回読む
  python3 card_dump.py --save dump.json # 結果を JSON にも保存
  python3 card_dump.py --debug          # 送受信した生データも表示（不具合調査用）
  python3 card_dump.py --max-blocks 64  # 1サービスあたりの最大読み取りブロック数
  python3 card_dump.py --services 0x010B,0x0209   # 指定サービスだけを標準コマンドで読む（安定）
  python3 card_dump.py --services 0x010B --transparent  # 指定サービスを透過通信で読む
"""

from __future__ import annotations

import argparse
import json
import sys
import time

DEBUG = False

# ---------------------------------------------------------------------------
# 表示用の辞書
# ---------------------------------------------------------------------------

SYSTEM_NAMES = {
    0x0003: "交通系IC (Suica/PASMO/ICOCA 等)",
    0x04C1: "nanaco",
    0x811D: "楽天Edy",
    0xFE00: "共通領域 (学生証・社員証・WAON 等)",
    0x12FC: "NDEF",
    0x88B4: "FeliCa Lite-S",
    0x957A: "住基カード",
}

ATTR_NAMES = {
    0x08: "ランダム 読み書き 鍵あり",
    0x09: "ランダム 読み書き 鍵なし",
    0x0A: "ランダム 読み専用 鍵あり",
    0x0B: "ランダム 読み専用 鍵なし",
    0x0C: "サイクリック 読み書き 鍵あり",
    0x0D: "サイクリック 読み書き 鍵なし",
    0x0E: "サイクリック 読み専用 鍵あり",
    0x0F: "サイクリック 読み専用 鍵なし",
    0x10: "パース 直接 鍵あり",
    0x11: "パース 直接 鍵なし",
    0x12: "パース キャッシュバック 鍵あり",
    0x13: "パース キャッシュバック 鍵なし",
    0x14: "パース 減額 鍵あり",
    0x15: "パース 減額 鍵なし",
    0x16: "パース 読み専用 鍵あり",
    0x17: "パース 読み専用 鍵なし",
}

STANDARDS = {0x03: "ISO 14443 Type A", 0x07: "ISO 15693", 0x11: "FeliCa"}


def hx(b: bytes) -> str:
    return b.hex().upper()


def printable(b: bytes) -> str:
    return "".join(chr(c) if 0x20 <= c < 0x7F else "." for c in b)


def sjis(b: bytes) -> str:
    try:
        s = b.rstrip(b"\x00 ").decode("shift_jis")
    except UnicodeDecodeError:
        return ""
    return s if s and all(ch.isprintable() for ch in s) and any(ord(ch) > 0x7F for ch in s) else ""


# ---------------------------------------------------------------------------
# PC/SC と RC-S300 透過通信
# ---------------------------------------------------------------------------


def transmit(conn, apdu: list[int]) -> tuple[bytes, int, int]:
    if DEBUG:
        print(f"    >> {bytes(apdu).hex(' ').upper()}")
    data, sw1, sw2 = conn.transmit(apdu)
    if DEBUG:
        print(f"    << {bytes(data).hex(' ').upper()}  SW={sw1:02X}{sw2:02X}")
    return bytes(data), sw1, sw2


def parse_tlv(buf: bytes) -> dict[int, bytes]:
    """BER-TLV を {tag: value} に（同じタグは最後のものを採用）"""
    out, i = {}, 0
    while i < len(buf):
        tag = buf[i]
        i += 1
        if tag & 0x1F == 0x1F and i < len(buf):  # 2バイトタグ
            tag = (tag << 8) | buf[i]
            i += 1
        if i >= len(buf):
            break
        ln = buf[i]
        i += 1
        if ln == 0x81:
            ln, i = buf[i], i + 1
        elif ln == 0x82:
            ln, i = int.from_bytes(buf[i : i + 2], "big"), i + 2
        out[tag] = buf[i : i + ln]
        i += ln
    return out


class FeliCa:
    """RC-S300 の透過セッション経由で FeliCa コマンドを送る"""

    MAX_RETRY = 5

    def __init__(self, conn):
        self.conn = conn
        self.reconnects = 0

    def _open_session(self):
        transmit(self.conn, [0xFF, 0x50, 0x00, 0x00, 0x02, 0x81, 0x00, 0x00])  # Start Transparent Session
        transmit(self.conn, [0xFF, 0x50, 0x00, 0x02, 0x04, 0x8F, 0x02, 0x03, 0x00, 0x00])  # Switch Protocol: FeliCa

    def _reconnect(self):
        """リーダーが「カードが離れた」と報告したときに接続し直す"""
        self.reconnects += 1
        if DEBUG:
            print("    !! 接続が切れたので再接続します")
        try:
            self.conn.disconnect()
        except Exception:
            pass
        print("  接続が切れました。カードを一度離して、置き直してください（15秒待ちます）...", flush=True)
        last = None
        for _ in range(50):  # 最大約15秒待つ
            time.sleep(0.3)
            try:
                self.conn.connect()
                self._open_session()
                return
            except Exception as e:
                last = e
        raise last

    def __enter__(self):
        self._open_session()
        return self

    def __exit__(self, *exc):
        try:
            transmit(self.conn, [0xFF, 0x50, 0x00, 0x00, 0x02, 0x82, 0x00, 0x00])  # End Transparent Session
        except Exception:
            pass

    def command(self, payload: bytes, timeout_us: int = 100_000) -> bytes | None:
        """payload = コマンドコード以降。戻り値 = 応答のレスポンスコード以降"""
        frame = bytes([len(payload) + 1]) + payload
        body = (
            bytes([0x5F, 0x46, 0x04]) + timeout_us.to_bytes(4, "little")
            + bytes([0x95, 0x82]) + len(frame).to_bytes(2, "big") + frame
        )
        apdu = [0xFF, 0x50, 0x00, 0x01, 0x00, *len(body).to_bytes(2, "big"), *body, 0x00, 0x00, 0x00]
        for attempt in range(self.MAX_RETRY + 1):
            try:
                data, sw1, sw2 = transmit(self.conn, apdu)
                break
            except Exception:
                if attempt == self.MAX_RETRY:
                    raise
                self._reconnect()
        if (sw1, sw2) != (0x90, 0x00):
            return None
        resp = parse_tlv(data).get(0x97)
        if not resp or len(resp) < 2:
            return None
        return resp[1 : resp[0]]  # 先頭の長さバイトを除く

    # --- FeliCa コマンド -------------------------------------------------

    def polling(self, system_code: int) -> tuple[bytes, bytes, int] | None:
        r = self.command(bytes([0x00, system_code >> 8, system_code & 0xFF, 0x01, 0x0F]))
        if not r or r[0] != 0x01 or len(r) < 17:
            return None
        sc = int.from_bytes(r[17:19], "big") if len(r) >= 19 else system_code
        return r[1:9], r[9:17], sc

    def request_system_code(self, idm: bytes) -> list[int]:
        r = self.command(bytes([0x0C]) + idm)
        if not r or r[0] != 0x0D:
            return []
        n = r[9]
        return [int.from_bytes(r[10 + 2 * i : 12 + 2 * i], "big") for i in range(n)]

    def search_services(self, idm: bytes, limit: int = 1024) -> list[dict]:
        found = []
        for idx in range(limit):
            r = self.command(bytes([0x0A]) + idm + idx.to_bytes(2, "little"))
            if not r or r[0] != 0x0B:
                break
            code_bytes = r[9:]
            code = int.from_bytes(code_bytes[:2], "little")
            if code == 0xFFFF:
                break
            if len(code_bytes) >= 4:
                end = int.from_bytes(code_bytes[2:4], "little")
                found.append({"kind": "area", "code": code, "end": end})
            else:
                found.append({"kind": "service", "code": code, "attr": code & 0x3F})
        return found

    def read_block(self, idm: bytes, service: int, block: int) -> bytes | None:
        r = self.command(
            bytes([0x06]) + idm + bytes([0x01]) + service.to_bytes(2, "little")
            + bytes([0x01, 0x80, block & 0xFF])
        )
        if not r or r[0] != 0x07 or r[9] != 0x00:
            return None
        return r[12:28]


def read_services_simple(conn, services: list[int], max_blocks: int) -> dict:
    """透過通信を使わず、RC-S300 内蔵の SELECT FILE / READ BINARY で読む"""
    data, sw1, sw2 = transmit(conn, [0xFF, 0xCA, 0x00, 0x00, 0x00])
    idm = hx(data) if (sw1, sw2) == (0x90, 0x00) else "?"
    data, sw1, sw2 = transmit(conn, [0xFF, 0xCA, 0x01, 0x00, 0x00])
    pmm = hx(data) if (sw1, sw2) == (0x90, 0x00) else "?"
    sysinfo: dict = {"system_code": "(標準コマンドで読み取り)", "name": "", "IDm": idm, "PMm": pmm,
                     "areas": [], "services": []}
    result: dict = {"IDm": idm, "PMm": pmm, "systems": [sysinfo]}
    for code in services:
        svc: dict = {"code": f"0x{code:04X}", "attr": ATTR_NAMES.get(code & 0x3F, f"0x{code & 0x3F:02X}"),
                     "blocks": []}
        sysinfo["services"].append(svc)
        _, sw1, sw2 = transmit(conn, [0xFF, 0xA4, 0x00, 0x01, 0x02, code & 0xFF, code >> 8])
        if (sw1, sw2) != (0x90, 0x00):
            svc["attr"] += f"  (SELECT FILE 失敗 SW={sw1:02X}{sw2:02X})"
            continue
        for b in range(max_blocks):
            data, sw1, sw2 = transmit(conn, [0xFF, 0xB0, 0x00, b, 0x10])
            if (sw1, sw2) != (0x90, 0x00) or not data:
                break
            data = bytes(data)
            svc["blocks"].append({"no": b, "hex": hx(data), "ascii": printable(data), "sjis": sjis(data)})
        print(f"    サービス 0x{code:04X}: {len(svc['blocks'])} ブロック", flush=True)
    return result


# ---------------------------------------------------------------------------
# 読み取り本体
# ---------------------------------------------------------------------------


def wait_card():
    try:
        from smartcard.CardRequest import CardRequest
        from smartcard.Exceptions import CardRequestTimeoutException
    except ImportError:
        sys.exit("pyscard が必要です: pip install pyscard")
    print("カードをリーダーの上に置いてください（読み取りが終わるまで離さないでください）...", flush=True)
    try:
        svc = CardRequest(timeout=60, newcardonly=False).waitforcard()
    except CardRequestTimeoutException:
        sys.exit("時間内にカードがかざされませんでした。")
    except Exception as e:
        sys.exit(f"リーダーを利用できません: {e}")
    svc.connection.connect()
    # CardService が破棄されると接続も切れるので、呼び出し側で保持できるよう両方返す
    return svc, svc.connection


def basic_info(conn) -> dict:
    atr = bytes(conn.getATR())
    info = {"リーダー": str(conn.getReader()), "ATR": hx(atr)}

    rid = bytes.fromhex("A000000306")
    i = atr.find(rid)
    info["is_felica"] = False
    if i >= 0 and len(atr) >= i + 8:
        info["規格"] = STANDARDS.get(atr[i + 5], f"0x{atr[i + 5]:02X}")
        info["名前コード"] = f"0x{int.from_bytes(atr[i + 6:i + 8], 'big'):04X}"
        info["is_felica"] = atr[i + 5] == 0x11
    elif len(atr) > 4:
        k = atr[1] & 0x0F
        info["ヒストリカルバイト"] = hx(atr[-k - 1 : -1]) if k else ""

    for label, p1 in [("UID/IDm (GET DATA 00)", 0x00), ("GET DATA 01", 0x01)]:
        data, sw1, sw2 = transmit(conn, [0xFF, 0xCA, p1, 0x00, 0x00])
        if (sw1, sw2) == (0x90, 0x00) and data:
            info[label] = hx(data)
    return info


def dump_felica(conn, max_blocks: int, result: dict, only_services: list[int] | None = None) -> dict:
    """result に結果を書き込みながら読む（途中で例外が出ても読めた分が残る）"""
    with FeliCa(conn) as fc:
        first = fc.polling(0xFFFF)
        if not first:
            result["error"] = "FeliCa の透過通信に失敗しました（--debug で詳細を確認できます）"
            return result
        idm0, pmm0, _ = first
        result["IDm"], result["PMm"] = hx(idm0), hx(pmm0)
        result["ICタイプ(PMm 2バイト目)"] = f"0x{pmm0[1]:02X}"

        codes = fc.request_system_code(idm0) or [first[2]]
        for sc in codes:
            p = fc.polling(sc)
            if not p:
                result["systems"].append({"system_code": f"0x{sc:04X}", "error": "polling 失敗"})
                continue
            idm, pmm, _ = p
            sysinfo: dict = {
                "system_code": f"0x{sc:04X}",
                "name": SYSTEM_NAMES.get(sc, ""),
                "IDm": hx(idm),
                "PMm": hx(pmm),
                "areas": [],
                "services": [],
            }
            result["systems"].append(sysinfo)  # 途中で中断しても残るよう先に追加
            print(f"  システム 0x{sc:04X} を探索中...", flush=True)
            if only_services:
                items = [{"kind": "service", "code": c, "attr": c & 0x3F} for c in only_services]
            else:
                items = fc.search_services(idm)
            print(f"    エリア・サービス {len(items)} 件を発見。読み取り中...", flush=True)
            for item in items:
                if item["kind"] == "area":
                    sysinfo["areas"].append(f"0x{item['code']:04X}-0x{item['end']:04X}")
                    continue
                code, attr = item["code"], item["attr"]
                svc = {
                    "code": f"0x{code:04X}",
                    "attr": ATTR_NAMES.get(attr, f"0x{attr:02X}"),
                    "blocks": [],
                }
                sysinfo["services"].append(svc)  # 読み取り中に中断しても残るよう先に追加
                if attr & 0x01:  # 鍵なし（暗号化なし）で読める
                    for b in range(max_blocks):
                        data = fc.read_block(idm, code, b)
                        if data is None:
                            break
                        svc["blocks"].append(
                            {"no": b, "hex": hx(data), "ascii": printable(data), "sjis": sjis(data)}
                        )
            print(f"    サービス {len(sysinfo['services'])} 個を確認", flush=True)
        if fc.reconnects:
            result["再接続回数"] = fc.reconnects
    return result


def print_report(info: dict, felica: dict | None) -> None:
    print("\n" + "=" * 64)
    print("■ 基本情報")
    for k, v in info.items():
        if k != "is_felica":
            print(f"  {k}: {v}")
    if not felica:
        print("=" * 64)
        return
    print("\n■ FeliCa")
    for k in ("IDm", "PMm", "ICタイプ(PMm 2バイト目)", "再接続回数", "error"):
        if k in felica:
            print(f"  {k}: {felica[k]}")
    for s in felica["systems"]:
        print(f"\n  ── システム {s['system_code']} {s.get('name', '')}")
        if "error" in s:
            print(f"     {s['error']}")
            continue
        print(f"     IDm: {s['IDm']}  PMm: {s['PMm']}")
        if s["areas"]:
            print(f"     エリア: {', '.join(s['areas'])}")
        for svc in s["services"]:
            mark = "読取可" if svc["blocks"] else "  -  "
            print(f"     [{mark}] サービス {svc['code']}  {svc['attr']}")
            for b in svc["blocks"]:
                extra = f"  {b['sjis']}" if b["sjis"] else ""
                print(f"         {b['no']:3d}: {b['hex']}  |{b['ascii']}|{extra}")
    print("=" * 64)


def main() -> None:
    global DEBUG
    ap = argparse.ArgumentParser(description="ICカードから読める情報をできるだけ取得する")
    ap.add_argument("--save", metavar="FILE", help="結果を JSON で保存する")
    ap.add_argument("--debug", action="store_true", help="送受信の生データを表示する")
    ap.add_argument("--max-blocks", type=int, default=32, help="1サービスあたりの最大ブロック数 (既定 32)")
    ap.add_argument("--services", metavar="CODES",
                    help="探索せずに読むサービスコード（例: 0x010B,0x0209）")
    ap.add_argument("--transparent", action="store_true",
                    help="--services 指定時も透過通信で読む（既定は標準コマンド）")
    args = ap.parse_args()
    DEBUG = args.debug
    only = [int(x, 16) for x in args.services.split(",")] if args.services else None

    svc, conn = wait_card()  # svc は接続を保つために保持しておく
    try:
        info = basic_info(conn)
        felica = None
        if only and not args.transparent:
            print("  標準コマンド (SELECT FILE / READ BINARY) で読み取り中...", flush=True)
            try:
                felica = read_services_simple(conn, only, args.max_blocks)
            except Exception as e:
                felica = {"systems": [], "error": f"読み取りに失敗しました（{e.__class__.__name__}: {e}）"}
        elif info["is_felica"]:
            felica = {"systems": []}
            try:
                felica = dump_felica(conn, args.max_blocks, felica, only)
            except Exception as e:
                felica["error"] = f"読み取りが途中で中断しました（{e.__class__.__name__}）。ここまでの結果を表示します。"
    finally:
        try:
            conn.disconnect()
        except Exception:
            pass

    print_report(info, felica)
    if args.save:
        with open(args.save, "w", encoding="utf-8") as f:
            json.dump({"basic": info, "felica": felica}, f, ensure_ascii=False, indent=2)
        print(f"保存しました: {args.save}")


if __name__ == "__main__":
    main()