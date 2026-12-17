"""PC/SC 経由で IC カード（FeliCa / NFC）の ID を読み取る。

1. まずリーダー(RC-S300)を FeliCa 専用に切り替えて Polling し、IDm を取る。
   スマホ（モバイルSuica）は通常 Type A の乱数IDで応答するため、この手順が必要。
   リーダーへの直接命令（エスケープ）を使うので、Windows 標準ドライバーでは
   レジストリ EscapeCommandEnable=1 が必要。
2. それが使えない/応答がない場合は、PC/SC 標準の UID 取得 APDU にフォールバック。
"""
import time

# PC/SC 標準の「カード固有IDを取得」APDU
GET_UID = [0xFF, 0xCA, 0x00, 0x00, 0x00]

# PC/SC 2.01 Part 3 transparent session（RC-S300 で FeliCa を直接扱う）
_START = [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x81, 0x00]
_END = [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x82, 0x00]
_SWITCH_FELICA = [0xFF, 0xC2, 0x00, 0x02, 0x04, 0x8F, 0x02, 0x03, 0x00]
_TIMEOUT_1S = [0x5F, 0x46, 0x04, 0x40, 0x42, 0x0F, 0x00]  # 応答待ち 1,000,000µs（リトルエンディアン）
SYSTEM_CODES = (0x0003, 0xFFFF)  # 0003 = 交通系(Suica)。スマホはこれで応答する


class CardError(Exception):
    pass


def _felica_poll_apdu(system_code: int) -> list[int]:
    poll = [0x06, 0x00, system_code >> 8, system_code & 0xFF, 0x01, 0x00]
    data = [0x95, len(poll), *poll, *_TIMEOUT_1S]
    return [0xFF, 0xC2, 0x00, 0x01, len(data), *data, 0x00]


def _parse_poll(resp: list[int]) -> bytes | None:
    """応答 TLV から 97(応答データ) を取り出し、Polling 応答の IDm を返す。"""
    i = 0
    while i + 1 < len(resp):
        tag, ln = resp[i], resp[i + 1]
        val = resp[i + 2:i + 2 + ln]
        if tag == 0x97 and len(val) >= 10 and val[1] == 0x01:
            return bytes(val[2:10])
        i += 2 + ln
    return None


def _read_felica_escape(scard, ctx, reader: str) -> tuple[bytes | None, bool]:
    """(IDm, エスケープが使えたか) を返す。"""
    hr, h, _ = scard.SCardConnect(ctx, reader, scard.SCARD_SHARE_DIRECT, 0)
    if hr != scard.SCARD_S_SUCCESS:
        return None, False
    esc = scard.SCARD_CTL_CODE(3500)

    def ctl(apdu):
        return scard.SCardControl(h, esc, apdu)

    try:
        hr, _ = ctl(_START)
        if hr != scard.SCARD_S_SUCCESS:
            return None, False
        try:
            ctl(_SWITCH_FELICA)
            for sc in SYSTEM_CODES:
                hr, resp = ctl(_felica_poll_apdu(sc))
                if hr == scard.SCARD_S_SUCCESS and (idm := _parse_poll(resp)):
                    return idm, True
            return None, True
        finally:
            ctl(_END)  # 必ず通常モードに戻す（戻さないとリーダーが固まる）
    finally:
        scard.SCardDisconnect(h, scard.SCARD_LEAVE_CARD)


def _read_uid(scard, ctx, reader: str) -> bytes | None:
    hr, h, proto = scard.SCardConnect(
        ctx, reader, scard.SCARD_SHARE_SHARED, scard.SCARD_PROTOCOL_T0 | scard.SCARD_PROTOCOL_T1)
    if hr != scard.SCARD_S_SUCCESS:
        return None
    try:
        pci = scard.SCARD_PCI_T1 if proto == scard.SCARD_PROTOCOL_T1 else scard.SCARD_PCI_T0
        hr, resp = scard.SCardTransmit(h, pci, GET_UID)
        if hr != scard.SCARD_S_SUCCESS or len(resp) < 3 or resp[-2:] != [0x90, 0x00]:
            return None
        return bytes(resp[:-2])
    finally:
        scard.SCardDisconnect(h, scard.SCARD_LEAVE_CARD)


def read_idm(timeout: int = 30, prompt=print) -> bytes:
    """カードがかざされるまで待ち、IDm/UID を返す。"""
    try:
        from smartcard import scard
    except ImportError as e:
        raise CardError("pyscard が入っていません (pip install pyscard)") from e

    hr, ctx = scard.SCardEstablishContext(scard.SCARD_SCOPE_USER)
    if hr != scard.SCARD_S_SUCCESS:
        raise CardError("スマートカードサービスに接続できません")
    try:
        hr, readers = scard.SCardListReaders(ctx, [])
        if hr != scard.SCARD_S_SUCCESS or not readers:
            raise CardError("ICカードリーダーが見つかりません。接続を確認してください。")
        reader = next((r for r in readers if "PaSoRi" in r or "FeliCa" in r), readers[0])

        prompt("カード（またはスマホ）をリーダーにかざしてください…")
        deadline = time.monotonic() + timeout
        escape_ok = False
        uid = None
        while time.monotonic() < deadline:
            # カードが来るまで待つ（物理Suicaは FeliCa、スマホは Type A として見える）
            hr, st = scard.SCardGetStatusChange(ctx, 500, [(reader, scard.SCARD_STATE_UNAWARE)])
            present = hr == scard.SCARD_S_SUCCESS and st[0][1] & scard.SCARD_STATE_PRESENT
            if not present:
                time.sleep(0.3)
                continue
            idm, escape_ok = _read_felica_escape(scard, ctx, reader)
            if idm:
                return idm
            uid = _read_uid(scard, ctx, reader)
            if uid and not (len(uid) == 4 and uid[0] == 0x08):
                return uid
            time.sleep(0.5)
    finally:
        scard.SCardReleaseContext(ctx)

    if uid:
        # ISO 14443 Type A で 4バイト・先頭 0x08 は「かざすたびに変わる乱数UID」
        hint = "" if escape_ok else (
            "（スマホの場合: リーダーの直接命令が無効です。README の EscapeCommandEnable を設定してください）")
        raise CardError("かざすたびにIDが変わるカードしか読めませんでした。"
                        "Suica など FeliCa カードを1枚だけかざしてください。" + hint)
    raise CardError("カードが検出されませんでした（タイムアウト）")
