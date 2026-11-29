# ADR-0011: MCP のプロトコル層を nlink-jp/mcp にする — 新旧両方の時代を話す

| 項目 | 値 |
|-------|-----|
| Status | **Accepted**（2026-11-28） |
| Date | 2026-11-28 |
| Binds | pcap-analyzer-mcp |
| Decision makers | nlink-jp maintainers |
| Triggered by | 組織 ADR-030（MCP の実装は新旧両方の時代を話し、プロトコル層は nlink-jp/mcp だけから取る）。issue nlink-jp/pcap-analyzer-mcp#2 |

## Context

`internal/mcpserver`・`internal/transport`・`internal/jsonrpc` は、data-toolbox-mcp から移植した手書きの stdio MCP
サーバだった。版は固定の 2024-11-05 で、旧方式（`initialize` の握手）だけを話す。そのため、2026-07-28 版の新方式
専用のクライアントからはつながらない。pcap-analyzer-mcp は家系 C（mcpserver。nlink-jp/mcp の文書 server-migration
§1）に属し、その参照実装は data-toolbox-mcp（同リポの ADR-0013）である。実際の相手の測り直し（2026-11-27、
ADR-030 §7）は asn-lookup の ADR-0001 にある。Claude Code 2.1.311・gem-agent・lagent は、どれも両対応だった。

## Decision

共通の方針（nlink-jp/mcp の `docs/ja/server-migration.ja.md`、v0.3.0）に従う。このリポに当てはまる項目は次のとおり。

1. **外から見える形は変えない（方針 §2）。** `mcpserver.New(name, version, transport, logger)`・`RegisterTool`・
   `Tool`・`ToolHandler`・`SetInstructions`・`RequestMeta`・`WithRequestMeta`・`ContentBlock` を残し、足すものは
   無い。`Serve(ctx)` は、登録順に `AddTool` してから `ToolServer.Serve` を呼ぶ。ハンドラの値は JSON の text block
   1 つに、`*toolerr.Error` はその `{code, message, details}` の JSON の isError に、ほかの error は文の isError に
   写す。`req.Meta` は ctx に載せ、`RequestMeta` で読める（ADR-0008）。
2. **層の自前の panic の回収は外す（方針 §4）。** 呼び出しの中の panic には、モジュールが -32603 を返し、サーバは
   動き続ける。これまでは isError の `internal_error` の結果だった。`internal/job` の回収は残す。裏のジョブの panic は、
   これまでどおり `internal_error` の失敗したジョブとして `check_job` が知らせる。
3. **transport（方針 §2）**: `transport.NewStdioTransport(in, out)` は、入出力の入れ物として残す（`In`・`Out`）。
   1 MiB の `bufio.Scanner` と、読み書きの処理と、その試験は消す。`internal/jsonrpc` は、プロトコル層だけが
   使っていたので消す。
4. **選択肢（方針 §2）**: `Workers` は 1（呼び出しは 1 つずつ処理していた。同期のキャプチャ全体の呼び出しは、
   いまも後ろの呼び出しを待たせる。重いツールが `async` を持つのはそのためである）、`QueueDepth` は 256。ログは、
   リポの `internal/logging` が作る slog をそのまま渡す。ロガーがなければ、`New` は Warn 以上を stderr に出す。
5. **変わる振る舞い（方針 §4）**:
   - 未知のツールは -32601 から -32602 になる。`ping` には -32601 ではなく `{}` を返す。
   - initialize の前の `tools/*` は -32602 になる。オブジェクトでない `arguments` も -32602 になる。
   - `"id":null` の要求は -32600 になる（これまでは通知として黙っていた）。
   - 1 行の上限は 1 MiB から 16 MiB になる。上限を超えた行には -32600 を 1 回返して読み続ける（下の不具合を参照）。
     空行には答えなくなる（これまでは -32700）。
   - stdout への書き込みの失敗で止まる（これまではログに出して読み続けた）。
   - 版は 2024-11-05 固定から、旧方式の交渉と新方式に変わる。
   - SIGINT・SIGTERM（`execute` の中の `signal.NotifyContext`）で、読み取りの途中でもサーバの ctx が取り消される。
     動いている呼び出しは取り消され、`Serve` はモジュールのシャットダウンの猶予（5 秒）のうちに戻る。
6. **取り消し（方針 §5）**: `notifications/cancelled` で、同期の呼び出しの ctx が取り消される。それがコンテナの実行を
   終わらせる。`podman run` の手元のクライアントを殺し、続けてコンテナを名前で止める（下の不具合を参照）。モジュールは、
   取り消された呼び出しには答えない。`async: true` の呼び出しはジョブの ID をすぐ返し、ジョブはサーバの寿命の ctx で
   動く（ADR-0006）。そのため、ジョブを始めた呼び出しを取り消しても、ジョブは止まらない。`Serve` が戻ったら（信号でも、
   もうどのクライアントも結果を受け取れない EOF でも）、ジョブを取り消し、最大 60 秒待つ。それぞれのジョブは、プロセスが
   終わる前に自分のコンテナを消す。
   **これは、`podman run` などは `context.WithoutCancel` で最後まで動かす、という方針 §5 の決まりから外れる。** その
   決まりは、サーバが持ち続ける状態を作る命令（data-toolbox の長く生きるコンテナ）のためのものである。ここでは
   `podman run --rm` そのものが解析で、最後まで動かせば上限時間も行数の上限も効かなくなる。代わりに実行に名前を付け、
   殺したクライアントが残したものをその名前で消す（`podman rm -f`）。決まりが守ろうとしているもの——何にも記録されない
   コンテナを残さないこと——は、これで守られる。取り消された
   `create_workspace` は `meta.json` を書かない。`extract_objects` は、これまでどおり作業用の階層を消す。いまは、
   コンテナが書くのをやめてから消す。
7. **依存**: `github.com/nlink-jp/mcp` を足す。
8. **版**: minor を上げる（v0.7.0）。

## 見つけた不具合（別の fix コミットで直した）

- **`podman run` を殺しても、コンテナは動き続けていた。** 上限時間、行数の上限で止めた問い合わせ、そして今回の取り消しは、
  どれも `podman run` の手元のクライアントの ctx を取り消して実行を終わらせる。それが殺すのはクライアントで、コンテナでは
  ない。2026-11-28 に（podman 6.2.1、macOS で）測ると、クライアントを殺したコンテナは 10 秒後も動いていた。上限時間を
  過ぎた tshark は CPU を使い続け、上限時間を過ぎた `extract_objects` は、消したはずの作業用の階層に書き続けうる。
  実行ごとに名前を付け（`--name pcap-analyzer-<乱数>`）、途中で終えた実行の後に `podman kill <名前>` を、取り消された
  ctx から切り離し、30 秒の上限つきで `podman rm -f <名前>` を送るようにした。`podman kill` ではない。起動から約
  100 ミリ秒で殺したクライアントは「Initialized」のままのコンテナを残し、`podman kill` はそれを拒む（「can only kill
  running containers」）。`podman rm -f` は、試したどの時点（20・100・300・800 ミリ秒）でも消した（実測）。実行の
  終わり方ごとに消すことを確かめる単体試験と、外すと落ちる、実際の podman に当てる統合試験（早い取り消しを含む）を
  足した。
- **終わるときに、裏のジョブを待っていなかった。** 信号や EOF で、非同期のジョブが片づく前にプロセスが終わっていた。
  そのため、ジョブの `podman run` のクライアントが死に、コンテナが残った。いまは、ジョブを取り消して待つ
  （`drainJobs`・`job.Manager.Wait`。試験つき）。
- **取り消しを `container_failed` と報告していた。** ジョブの記録にそう残っていた。呼び出し側は、実行の誤りを
  `toolerr.ContainerFailed` に通すようにした。取り消しは取り消しのまま残り、ジョブは「the job was cancelled: the
  server shut down while it ran」と記録する。
- **`meta.json` をその場で書いていた。** 書いている途中でプロセスが終わると、壊れたファイルが残り、ワークスペースが
  読めなくなっていた。いまは一時の名前で書いてから名前を変える（2 回目の書き込みが、その場で書き換えずにファイルを
  置き換えることを試験で確かめる）。
- **取り消した実行を、podman が無いと報告していた。** 殺したクライアントの終了コードは -1 で、`RunOnce` と
  `RunOnceStream` はそれを「podman not available」と読んでいた。取り消しは取り消しとして返すようにした。
- **取り消した `create_workspace` が、イメージの札の無いワークスペースを書きえた。** イメージの照会の失敗は許して札を
  空にするが、そこでの取り消しも同じ道を通っていた。`meta.json` を書かないようにした（server-migration §5）。直す前に
  落ちる試験つき。
- **上限を超えた行が 1 つあると、「parse error」を書き続けていた。** `bufio.Scanner` は、上限を超えた最初の行の後も
  `ErrTooLong` を返し続け、ループは答えては読み直していた。v0.6.5 に 1.1 MiB の行を送ると、2 秒で約 20 万行を出力した
  （実測）。モジュールは 16 MiB を超える行に -32600 を 1 回返して読み続ける。これを試験で押さえた。

## Consequences

- 新方式専用のクライアントからもつながる。旧方式のクライアントには、これまでどおり答える。
- 試験はモジュールの `client` で動かす（`internal/mcpserver`・`cmd`）。探りのクライアント 3 種の組み合わせを足した。
  フレームを自分で書く代役が 1 つある。上限を超えた行の試験は、どのクライアントも送らない壊れたフレームを送る必要が
  あるためで、ADR-030 §6 の除外の求め（issue nlink-jp/.github#2）に名を挙げる。
  Go の e2e（`e2e/`、ビルドタグつき）は、握手を自分で書く代わりに、モジュールのクライアントでバイナリを開く。

隙間が 2 つ残る。どちらも狭い。信号が来たときに動いている同期の呼び出しは、`Serve` が戻ってプロセスが終わるまでの
モジュールのシャットダウンの猶予（5 秒）のうちにコンテナを消す。そのときまだ消している途中なら、切られる。また、
クライアントが死んだ直後に送る `podman rm -f` が、podman のサービスがまだ処理中の作成より先に着くことは、理屈の上では
ありうる。20〜800 ミリ秒での実測と統合試験では、残ったものは無かった。後から `pcap-analyzer-*` のコンテナを掃除する
ものは無い。

> 追記（2026-11-29）: 1 つ目の隙間は ADR-0012 で閉じた。シャットダウンの猶予を `podman rm -f` の上限＋5 秒（35 秒）にした。
> `internal/mcpserver`・`internal/transport`・`internal/job` も ADR-0012 で nlink-jp/mcptool に替わった。

## Alternatives considered

| 案 | 採らない理由 |
|---|---|
| `mcpserver` を消し、ツールを直接モジュールに登録する | ツールと試験の登録の形がすべて変わる。薄い層を残せば、ツールは変わらない |
| 層の panic の回収を残し、panic を isError の結果のままにする | 方針 §3 は panic をモジュールに任せ、移行したサーバはみなその答えを共有する。ジョブの境目の回収は残す。ジョブには答える要求が無いからである |
| 名前ではなく `--cidfile` でコンテナを止める | 実行ごとに、サーバが持つ階層にファイルが要る。名前なら同じプロセスの中で渡して使える |

## References

- 組織 ADR-030、ADR-025、ADR-021 §4
- nlink-jp/mcp v0.3.0: `docs/ja/server-migration.ja.md`
- data-toolbox-mcp ADR-0013（家系 C の参照実装。その `podman exec` の実測は同じ所見である）
- ADR-0002（呼び出しごとに 1 つのコンテナ）、ADR-0006（非同期ジョブ）、ADR-0008（作業ディレクトリ）
- asn-lookup ADR-0001（実際の相手の測り直し）
- issue nlink-jp/pcap-analyzer-mcp#2
