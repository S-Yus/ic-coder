# iclock

Suica などの IC カード（PaSoRi）＋ PIN でファイルをロック（暗号化）／解除するツール。

## セットアップ（Windows）
```
py -m venv %USERPROFILE%\.venvs\iclock
%USERPROFILE%\.venvs\iclock\Scripts\pip install -r requirements.txt
```

### モバイルSuica を使う場合（一度だけ・管理者）
スマホは Type A の乱数IDで応答するため、リーダーを FeliCa 専用に切り替えて IDm を読む。
Windows 標準ドライバーではリーダーへの直接命令が無効なので、管理者 PowerShell で有効にしてから PaSoRi を抜き差しする。
```
$p = 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB\VID_054C&PID_0DC9&MI_00\<インスタンスID>\Device Parameters\WUDFUsbccidDriver'
New-Item -Force -Path $p | Out-Null; Set-ItemProperty -Path $p -Name EscapeCommandEnable -Type DWord -Value 1
```
iPhone は Suica を「エクスプレスカード」に設定しておく。

## 使い方（PowerShell / cmd から `iclock.cmd` を実行）

大切なファイルに使う前に、コピーで暗号化・復号と復旧キーを試してください。既定では変換後に元のファイルを削除します。元を残すには `--keep` を付けます。
| コマンド | 内容 |
|---|---|
| `iclock <ファイル/フォルダ>` | **かんたん操作**: ロックされていなければロック、されていれば解除（元の名前で指定してもよい） |
| `iclock init` | 初期設定。復旧キーが1回だけ表示されるので紙に控える |
| `iclock enroll --label Suica` | カードをかざして PIN を設定（予備カードも同様に登録） |
| `iclock lock <ファイル/フォルダ> [-r] [--hide-name] [--keep] [--card]` | ロック（`<名前>.iclock` になる） |
| `iclock unlock <ファイル/フォルダ> [-r] [--recovery]` | カード＋PIN（または復旧キー）で解除 |
| `iclock cards` / `iclock remove-card <ID>` | 登録カードの管理 |
| `iclock read-card` | カードの IDm を表示（動作確認） |

## 仕組み
- ファイルごとにランダム鍵で AES-256-GCM 暗号化。その鍵を「登録カード」と「復旧キー」それぞれの公開鍵で包んでヘッダに格納。
- カードの秘密鍵は Argon2id(PIN, secret = IDm + 端末秘密) で暗号化して `%APPDATA%\iclock\config.json` に保存。
- 端末秘密は Windows DPAPI で保護 → カードでの解除はこのPC・このユーザーでのみ可能。別PCでは復旧キーを使う。
- Suica の IDm は誰でも読めるので、実質の強さは PIN と「このPCであること」に依存する。PIN は長めに。
- 登録前にロックしたファイルは、後から登録したカードでは開けない。
- SSD ではファイルを削除しても完全には消えない。

## WSL から使う
`bin/iclock` が Windows 側の Python（`ICLOCK_WINPY`、既定 `%USERPROFILE%\.venvs\iclock`）を呼び出し、引数の WSL パスを Windows 形式に変換して渡す。設定は Windows と共通（`%APPDATA%\iclock`）。
```
bash bin/iclock lock --keep ~/example.txt
```

## 旧版

リポジトリ直下の `main.py` は、暗号化を行わない従来のカード情報表示ツールです。
