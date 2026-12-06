# ssh-mldsa-vanity

[English](README.md)

公開鍵に好きな文字列が入った、OpenSSH の `ssh-mldsa44-ed25519` 鍵ペアを生成します。ML-DSA-44 と Ed25519 を組み合わせた耐量子のハイブリッド鍵です。

```
ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRz...Xq9katabame0Lp...
                                         ^^^^^^^^
```

文字列を探すのは公開鍵の base64 部分です。`authorized_keys` や `https://github.com/<user>.keys` に表示される部分にあたります。

## 必要なもの

- x86_64 の Linux(AVX2 対応 CPU)
- GCC(または Clang)、make、git
- OpenSSL 3.5 以上(ヘッダーも必要です。例: `openssl-devel` / `libssl-dev`)
- 生成した鍵を使うには、`ssh-mldsa44-ed25519` に対応した OpenSSH 10.x(`ssh -Q key` で確認できます)

## ビルド

```bash
git clone https://github.com/katabame/ssh-mldsa-vanity.git
cd ssh-mldsa-vanity
make
```

`make` を実行すると、[mldsa-native](https://github.com/pq-code-package/mldsa-native) を `third_party/` に取得し、AVX2 版としてビルドします。
`.note.GNU-stack` に関するアセンブラの警告が出ますが、無害です。

## 使い方

```bash
./vanity -s <文字列> [-c] [-t スレッド数] [-o 出力先] [-C コメント]
```

| オプション | 説明 |
|---|---|
| `-s <文字列>` | 公開鍵に含めたい文字列(**必須**)。使える文字は `A-Z a-z 0-9 + /` |
| `-c` | 大文字小文字を区別する(既定は区別しない) |
| `-t <数>` | スレッド数(既定は全 CPU) |
| `-o <パス>` | 秘密鍵の保存先(既定は `id_mldsa44_ed25519`)。公開鍵は `<パス>.pub` に保存します。既存のファイルは上書きしません |
| `-C <コメント>` | 鍵のコメント(既定はなし) |

例:

```bash
./vanity -s alice -C "alice@laptop"
```

見つかった秘密鍵は、パーミッション `0600`、パスフレーズなしで保存されます。すぐにパスフレーズを設定してください。

```bash
ssh-keygen -p -f id_mldsa44_ed25519
```

画面に出るメッセージは、ロケールが `ja` で始まれば日本語、それ以外は英語になります。ロケールは `LC_ALL`、`LC_MESSAGES`、`LANG` の順に、最初に設定されているものを使います。日本語を強制したい場合は `LANG=ja_JP.UTF-8 ./vanity ...` のように実行してください。

## 所要時間の目安

AMD Ryzen AI MAX+ 395(16コア/32スレッド、約159万鍵/秒)での平均時間です。文字数が1つ増えるごとに、区別しない場合は32倍、区別する場合は64倍かかります。実際の時間は運によって大きく前後します。

| 文字数 | 区別しない | 区別する(`-c`) |
|---|---|---|
| 5 | 一瞬 | 1秒未満 |
| 6 | 1秒未満 | 約24秒 |
| 7 | 約12秒 | 約25分 |
| 8 | 約6分 | 約27時間 |
| 9 | 約3.4時間 | 約72日 |
| 10 | 約5日 | 約13年 |

## 仕組み

- 鍵の形式(OpenSSH 10.x の出力を調べて確認しています):
  - 公開鍵: `string "ssh-mldsa44-ed25519"` と `string (ML-DSA-44 公開鍵 1312B || Ed25519 公開鍵 32B)`
  - 秘密鍵: `string (ML-DSA-44 seed 32B || Ed25519 seed 32B)`
- Ed25519 側は最初に1つだけ作って固定します。公開鍵の base64 のうち97%以上は ML-DSA 側なので、こちらの seed だけを毎回 OpenSSL の CSPRNG(`RAND_priv_bytes`)で作り直して探します。
- OpenSSH の秘密鍵には seed しか入らないため、試すたびに FIPS 204 の鍵生成をすべて実行する必要があります。そこで、OpenSSL より約5.6倍速い mldsa-native の AVX2 実装を使っています。
- 安全のための確認:
  - 起動時に、ランダムな seed で mldsa-native と OpenSSL の結果が一致するか確かめます。
  - 鍵が見つかったら、OpenSSL でも公開鍵を計算し直して照合します。一致しなければ保存しません。

## ライセンス

MIT License です。詳しくは [LICENSE](LICENSE) を見てください。
mldsa-native のライセンスは Apache-2.0 OR ISC OR MIT です。
