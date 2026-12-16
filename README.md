# ic-coder

PC/SC 対応のリーダーで IC カードを読み取り、端末に表示する Python CLI です。FeliCa の詳細読み取りは Sony PaSoRi RC-S300 の透過通信を前提としています。カードへの書き込みや、鍵が必要な領域の認証・解除は行いません。

- 基本情報：ATR、対応するカードの UID / IDm など
- FeliCa：システム・エリア・サービス情報と、鍵なしで読めるブロック（HEX / ASCII / Shift_JIS）
- 必要に応じて JSON に保存

## 準備

Python 3.10 以上、PC/SC 対応リーダー、OS に対応するリーダードライバーが必要です。Linux では PC/SC サービス（`pcscd`）が使える状態にしてください。

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## 使い方

リーダーを接続し、表示に従って自分のカードや読み取り許可のあるテストカードを置きます。

```sh
python main.py
python main.py --max-blocks 16
python main.py --save dump.json
python main.py --help
```

| オプション | 内容 |
| --- | --- |
| `--max-blocks N` | 1サービスあたりの最大読み取りブロック数（既定：32） |
| `--services CODES` | 読むサービスをカンマ区切りの16進数で指定。既定ではリーダーの標準コマンドを使います |
| `--transparent` | `--services` 指定時にも透過通信を使います |
| `--debug` | 送受信の生データを端末に表示します |

FeliCa 以外は通常、基本情報のみ表示します。読める内容はカードとリーダーに依存します。動かないときは、OS がリーダーを認識しているか、別のアプリが使用中でないかを確認してください。

**実カードの出力を共有しないでください。** JSON、デバッグ出力、画面キャプチャにはカード固有の識別子や個人情報が含まれることがあります。Issue 等にはダミーデータを使ってください。
