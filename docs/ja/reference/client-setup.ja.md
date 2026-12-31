# クライアント設定

> Date: 2026-07-26

## 前提

```bash
make build            # → dist/pcap-analyzer-mcp
make runtime-image    # tshark イメージをローカルビルド（初回のみ数分）
./dist/pcap-analyzer-mcp doctor
```

動くかどうかを最短で確かめるには `doctor` を使います。期待される出力:

```
  [ok  ] config                 using defaults (no config file given)
  [ok  ] podman                 podman version 6.0.2
  [ok  ] podman machine         running
  [ok  ] analysis image         localhost/pcap-analyzer-runtime:latest (...), expecting tshark 4.0.17
  [ok  ] mount (default shares) /Users
  ...
```

## サーバーの登録

**絶対パス**で指定してください。MCP クライアントは `~` を展開せず、`PATH` にも依存しません。

### Claude Code

```bash
claude mcp add pcap-analyzer -- /absolute/path/to/dist/pcap-analyzer-mcp serve
```

### Claude Desktop

macOS では `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "pcap-analyzer": {
      "command": "/absolute/path/to/dist/pcap-analyzer-mcp",
      "args": ["serve"]
    }
  }
}
```

### 設定ファイルを使う場合

```json
{
  "mcpServers": {
    "pcap-analyzer": {
      "command": "/absolute/path/to/dist/pcap-analyzer-mcp",
      "args": ["serve", "--config", "/absolute/path/to/config.toml"]
    }
  }
}
```

`PCAP_ANALYZER_MCP_CONFIG` でも指定できます。設定は任意で、すべての値に実用的な
既定があるので、まずは設定なしで始めてください。

## キャプチャとワークスペースを置ける場所

macOS では podman が VM 内で動くため、**VM が共有しているパスしか読めません**。
既定では `/Users`、`/private/tmp`、`/var/folders` です。外付けディスクや
`/Volumes` 直下のキャプチャは、**到達可能な場所にコピーするまで解析できません**。

`doctor` はこれを推測しません。実際に read-only マウントを試して podman の答えを
そのまま報告します（`podman machine inspect` が共有パス一覧を公開していないため）。

`work_dir` も同じ制約を受けます。ホームディレクトリ配下が素直な選択です。

```
~/pcap-workspaces/
```

## 最初の一歩

サンプルを指してエージェントに開かせてみてください。

```
samples/mixed.pcapng を ~/pcap-workspaces の下にワークスペースとして開いて、
どんなプロトコルが流れているか教えて。
```

[`samples/README.md`][samples] に 11 段階の graded
ウォークスルーがあり、各段階で何が返るべきかまで書いてあります。

## トラブルシューティング

| 症状 | 原因と対処 |
|---|---|
| 全呼び出しが `container_failed` | podman が動いていない。macOS なら `podman machine start` |
| `analysis image ... not built` | `make runtime-image` |
| キャプチャをマウントできない | VM の共有パス外にある。`/Users` や `/private/tmp` 配下へコピーし、`doctor` で確認 |
| 分単位かかりクライアントがタイムアウト | `async: true` を付けて `check_job` でポーリング。判断材料は `describe_workspace` の `packet_count` / `file_size` |
| `payload_unavailable_truncated_capture` | 小さい snaplen で取得されたキャプチャで、ペイロードが記録されていない。`query_packets` と `protocol_hierarchy` は使える。`list_conversations` は snaplen が transport ヘッダまで削っていると 0 件になる（ストリーム番号がそこにあるため）— 素の空リストではなく理由を返す |
| `extract_objects` の応答で一部が `operation not permitted` を理由に `skipped` に入る | ホストの AV が抽出中のマルウェアを掴んで隔離した。ツールの不具合ではなく、他のオブジェクトは通常どおり返る。隔離されたこと自体が所見でもある。[実地ノート](field-notes.ja.md)を参照 — 除外設定で現物は回収できるが**保護を外す操作であり危険を伴う** |
| `ftp-data` の抽出で `.exe` が 1 件も取れない | tshark の ftp-data ディセクタがバイナリ `RETR` を書き出さない。AV とは無関係。`ftp.request.command` のクエリでファイル名・サイズは取れる。[実地ノート](field-notes.ja.md)を参照 |
| `job_not_found` | サーバーが再起動した。ジョブはインメモリなので、元のツールを再実行すればよい |
| 再ビルドしても反映されない | クライアントは登録時に起動したプロセスを保持し続ける。`make build` はディスク上のファイルを置き換えるだけで走行中のプロセスは変わらない。MCP サーバー（またはクライアント）を再起動する |
| 結果が足りない気がする | `matched` と `returned` を比べる。`matched` のほうが遥かに大きいなら、`limit` を上げるのではなく**フィルタを強める** |
| 呼び出しが長時間返らない | 実行は `[container.limits] timeout`（既定 30m）で打ち切られる。リクエストは直列処理なので、長い同期呼び出しは他をブロックする — 大きいキャプチャには `async` を使う |

### ログ

既定では stderr に出ます（多くのクライアントが拾います）。ファイルに残すには:

```toml
[log]
level = "debug"
file = "~/.local/state/pcap-analyzer-mcp/server.log"
```

起動時に 5 世代までローテートし、`0600` で書かれます。**パケットのペイロードは
どのレベルでもログに出ません。**

stdout には絶対にログを出さないでください。そこは JSON-RPC のチャネルであり、
1 行混ざるだけでプロトコルが壊れます。

#### Podman のログ

Podman は、コンテナの出力を、起動したサーバーに渡すほかにログドライバにも書きます。
このサーバーはそれを止めている（`--log-driver=none`）ので、結果が存在するのはツールの
応答と、`extract_objects` の場合はワークスペースの中だけです。

v0.8.1 までの版は止めていませんでした。Podman の既定の journald では、その出力
（アドレス、フィールドの値、再構成したストリームの内容）が、コンテナが消えた後も
journal に残っています。記録を残した実行の数は、macOS では次のコマンドで数えられます。

```bash
podman machine ssh "sudo journalctl -q -F CONTAINER_NAME" | grep -c '^pcap-analyzer-'
```

Linux では `journalctl` のコマンドを直接実行します。v0.7.0 より前の版はコンテナに名前を
付けていなかったので、記録は Podman が付けた名前で残っており、この数には入りません。
journald では、特定のコンテナの記録だけを消すことはできません。journal 自体の容量や
期間の上限で古いものから消えるか、journal を空にしたときにほかの記録と一緒に消えます。

## data-toolbox-mcp との併用

このサーバーは結果ファイルを書きません（ADR-0009）。行は `limit` と `max_bytes`
の範囲でレスポンスに載って返り、上限が落とした分は計上されます。SQL をかけたい
場合は、返ってきた行を自分で `work_dir` に保存し（1 行 1 JSON の JSONL にすれば
DuckDB がそのまま読みます）、そのパスを
[data-toolbox-mcp](https://github.com/nlink-jp/data-toolbox-mcp) の `load_data`
に渡してください。allowlist への登録は不要です — 資格情報のブラックリストを除き、
あなたが読めるファイルはそのまま読めます。

**渡す前にフィルタで絞ること。** `load_data` は渡されたファイルをコピーするので、
大きいキャプチャの無絞りエクスポートを渡すと全部複製されます。まず display filter
で絞り、`matched` で実際の規模を確かめてください。

## 関連

- [実践 Tips](tips.ja.md) — 調査の型、プロトコル別フィルタレシピ、結果の読み方
- [実地ノート](field-notes.ja.md) — 実マルウェアを扱うときの AV の挙動、除外設定の危険、ftp-data の制約
- [サンプルキャプチャ][samples] — 合成キャプチャでの 11 段階ウォークスルー
- [アーキテクチャ](architecture.ja.md) — 信頼境界・データフロー・セキュリティモデル
- [ADR](../adr/) — 各設計判断とその代償

[samples]: ../../../samples/README.md
