# ADR-0012: ツールの作法を nlink-jp/mcptool にする

| 項目 | 値 |
|-------|-----|
| Status | **Accepted**（2026-11-29） |
| Date | 2026-11-29 |
| Binds | pcap-analyzer-mcp |
| Decision makers | nlink-jp maintainers |
| Triggered by | 組織 ADR-031（MCP のツールの作法を 1 つのモジュールに置き、サーバは写すのをやめる）。issue nlink-jp/pcap-analyzer-mcp#3 |

## Context

ADR-0011 で、プロトコル層は nlink-jp/mcp に移った。その上の作法は、data-toolbox-mcp から写したまま残っていた。

- `internal/mcpserver`・`internal/transport`（結果と誤りの写し、入出力の入れ物）
- `internal/workdir`（`NewResolver(serverDirs…)`）
- `decode`（encoding/json の読み取り）
- `internal/toolerr` の `Error` 型
- `internal/job`（裏の解析。`[jobs] max_concurrent` 個の走り手と待ち行列、生きているジョブは 64 まで）
- 起動のつなぎ（`drainJobs`）

ツールは 12 本。ADR-0011 は、受け入れた隙間を 1 つ残していた。信号が来たときに動いている同期の呼び出しは、モジュールのシャットダウンの猶予（5 秒）のうちにコンテナを消さなければならず、`podman rm -f` の上限（30 秒）より短いので、消している途中で切られうる。

## Decision

mcptool の移行の方針（`docs/ja/migration.ja.md`、v0.1.6 まで）に従う。

1. **ツールの登録（方針 §2.1）**: `tools.Register(ms, d)` は、引数を取らない `get_usage`・`describe_runtime` を `mcptool.AddNoArgs`、残りの 10 本を `mcptool.Add` で登録し、誤りを返す。登録の表（`registration`）は残し、ハンドラは型つきの関数にする。スキーマはいまのまま。`internal/mcpserver`・`internal/transport` は消す。
2. **誤りの型（方針 §1）**: `internal/toolerr` はコードの定数と `ContainerFailed`（取り消しをそのまま返す）だけにする。`workspace_failed` を足し、返す場面の無い `object_too_large` を消す。
3. **ハンドラと誤り（方針 §2.2）**:

   | 場面 | いま | これから | details |
   |---|---|---|---|
   | 必須の引数を省いた（`null` も） | `missing_argument`（文はツールごと）か、ハンドラまで届いて別の誤り | mcptool の `missing_argument`（`missing required argument "…"`） | `argument: <名前>` |
   | 空の `workspace_id`・`pcap_path`・`protocol`（`extract_objects`） | `missing_argument` | `invalid_arguments`（文はいまのまま） | `argument: <名前>` |
   | 負の `stream`・`offset`・`length`・`limit`、`tcp`/`udp` でない `transport`・`protocol`、扱えない取り出しの `protocol`、tshark の知らない `fields` | `invalid_arguments`（details 無し。`fields` は `invalid_fields` だけ） | `invalid_arguments`（文はいまのまま） | `argument: <名前>`（ほかの details はいまのまま） |
   | `check_job` の `job_id` が空・空白 | `job_not_found` | `invalid_arguments`（「job_id is required」） | `argument: "job_id"` |
   | 未知の名前・大文字小文字の違う名前・型の誤り | `invalid_arguments`（encoding/json の文。大文字小文字の違いは通っていた） | `invalid_arguments`（mcptool の文） | `argument: <名前>` |
   | やめた work_dir の綴り（`workspace_root` など） | `work_dir_required`（新しい名前を挙げる） | 未知の名前（`invalid_arguments`）。mcptool の設計 §5.1 | `argument: <名前>` |
   | `get_usage`・`describe_runtime` に引数を付けた | 読まずに答えていた | `invalid_arguments` | `argument: <名前>` |

4. **コードの付け直し（同じ写しの不具合）**:
   - ワークスペースのディレクトリが作れない・読めない・消せない、`meta.json` が書けない、取り出しの作業用ディレクトリが作れない、取り出したオブジェクトの置き場が作れない・読めない: `invalid_arguments`（取り出しは `analysis_failed`）で返していた。呼び手の誤りではないので `workspace_failed` にする。
   - `meta.json` があるのに読めない（権限、I/O の誤り）: `workspace_not_found` で返していた。`workspace_failed` にする。無いとき、`<work_dir>/<workspace_id>` が普通のファイルのとき（ENOTDIR）、`meta.json` がディレクトリのとき（OS ごとに誤りが違うので `Stat` で見る）、壊れているとき、版が新しいときは `workspace_not_found` のまま。どれも呼び手が違う id を挙げたので、再試行では直らない。
   - 行を JSON にできない、作業用ディレクトリの固定名を作れない、`work_dir` を絶対パスにできない: `invalid_arguments` で返していた。サーバの中の失敗なので `internal_error` にする。
5. **`get_usage`（mcptool の設計 §5.1）**: 答えを平文にする。中身は `usageDoc` のまま、節ごとの見出しと 1 行ずつの項目で書き出す（`usageText`。地図の項目は名前の順）。いままでは地図をそのまま JSON で返していた。誤りの表に `invalid_arguments`（引数の名前の読み方）・`missing_argument`・`invalid_workspace_id`・`workspace_failed`・`tshark_failed`・`internal_error` の行を足し、表の試験を `toolerr` のソースから読む形にする。
6. **work_dir（方針 §2.4）**: リゾルバは `cmd` の `workDirResolver` で `mcptool/workdir.New(pgwd.Options{Protected: …, RequiredHint: …})` として作る。守る場所（`serverOwnedDirs` の各ディレクトリを `pathguard.ServerDir`）と `RequiredHint` の文はいまのまま。`internal/workdir` は消す。
7. **ジョブ（方針 §2.5）**:
   - `internal/job` を、`internal/tools/jobs.go` の `NewJobs`（`job.Manager[Progress]`、`Runners: [jobs] max_concurrent`・`MaxLive: 64`）に替える。待ち行列、生きているジョブの上限 64、終わったジョブを 32 まで残すことは、いまと同じ。
   - 進み具合（`phase`・`rows`・`note`）は `Progress` で報告する。仕事は走り出すと `reading` を報告する（いままで待ち行列を出たときにそうしていた）。
   - サーバが止めたジョブは `cancelled` になる。いままでは `failed` と記録していた。`error` の文（「the job was cancelled: …」「server shut down before the job started」）とコード（`analysis_failed`）はいまのまま。
   - `check_job` の答えは `statusOf` が組み立て、欄（`job_id`・`tool`・`state`・`progress`・`result`・`error`・`started_at`・`finished_at`）と時刻の UTC はいまのまま。
   - ジョブの中の panic は `internal_error`（「the server hit a bug running this job: …」）のまま。いままでは誤りの文に stack を入れてクライアントに返していた。stack はサーバのログにだけ出す（mcptool のジョブの管理が値を 128 バイトで切る）。
   - 受け付けられなかったジョブは、いまと同じく `analysis_failed`（上限 64 と、止まった後）で答える。
8. **起動（方針 §2.3）**: `serve` は `newServer` で `mcptool.New` を作り、`serve.Run(cmd.Context(), …)` で走らせる。
   - ジョブは `serve.Options.Background` に渡し、`DrainTimeout` は 60 秒のまま（`serveOptions`）。
   - `mcptool.Options.ShutdownGrace` を `shutdownGrace`（`podman.StopTimeout` ＋ 5 秒 ＝ 35 秒）にする。信号が来たときに動いている同期の呼び出しは、`podman rm -f` の上限のうちにコンテナを消し終える。ADR-0011 の 1 つ目の隙間はこれで閉じる。信号から終わるまでは、最長で 35 秒 ＋ 60 秒になる。
   - SIGINT・SIGTERM は、いまと同じく `root.go` の `execute` がコマンドの全体で持つ。`serve.Run` は `Serve` が戻るとシグナルを手放すが、外側が持ち続けるので、流し終える間の 2 回目のシグナルでコンテナを消す前にプロセスが終わることはない（voice-studio-mcp の検証で見つかった形）。
   - `Deps.ServerCtx` は消す。裏の解析は、ジョブの管理の ctx の下で走る。
   - 信号が来たらすぐにジョブを止める（`stopJobsOnSignal`。いままでジョブの ctx が信号で取り消されたのと同じ）。`serve.Run` がジョブを止めるのは `Serve` が戻ってからで、動いている呼び出しがあると猶予の 35 秒まで遅れる。その間に空いた走り手が待ち行列のジョブを取り、流し終える間に消すだけのコンテナを起こすのを防ぐ。入力の終わりでは信号の ctx は終わらず、`serve.Run` が止める。
9. **試験（方針 §5）**: 既存の試験の `call` は、本物の `Register` で組んだサーバを `tooltest` で開いて呼ぶ形にした。足す試験は次のとおり。
   - 探り 3 種とスキーマの契約、全ツールの未知の名前と大文字小文字の違う名前の断り、引数の誤りの答えの丸ごとの比較。
   - `check_job` の状態ごとの答え（別のタイムゾーンの時刻を UTC で答えることも）、受け付けなかったジョブの文、止めたジョブの `cancelled`、本物の panic の `internal_error`、同時に走るのが `max_concurrent` までであること、終わったジョブを 32 まで残すこと、信号ですぐにジョブを止めること（`serve` がその呼び出しを持つことも AST で）。
   - `get_usage` が平文で全ての節を持ち、表が全てのコード（ソースから読む）を挙げること。
   - 読めない `work_dir` と `meta.json` の `workspace_failed`、普通のファイルを指す id とディレクトリの `meta.json` の `workspace_not_found`。
   - `serve.Options`、既定の選択肢と `ShutdownGrace`（AST）、猶予がコンテナの後片づけの上限を超えること、ログの行き先。
   - 本物の podman で `-tags integration`（`internal/podman`・`internal/workspace`）と `-tags e2e`（`dist/` のバイナリ、11 段）を通した。e2e のクライアントは、平文の `get_usage` を読む `CallText` を持つ。
   - 移行の前後を `mcpsnap` v0.1.6 で比べた（前は v0.7.0、後は `dist/` のバイナリ。どちらも HOME を切り離した）。
10. **依存**: `github.com/nlink-jp/mcptool` v0.1.6 を足す。`github.com/nlink-jp/mcp` は v0.4.0 になる。
11. **版**: minor を上げる（v0.8.0）。

## 外から見える変化（mcptool の詳細設計 §5.1 から）

- 引数の誤りに `details.argument` が入る。必須の欠けは `missing_argument`、空は `invalid_arguments` になる（3 の表）。大文字小文字の違う名前を断る。引数を読まない 2 本が未知の名前を断る。
- `get_usage` の答えが平文になる。
- サーバが止めたジョブは `cancelled` になる（`failed` だった）。ジョブの panic の誤りに stack が入らなくなる。
- I/O の失敗が `workspace_failed`、サーバの中の失敗が `internal_error` になる（4）。
- `<`・`>`・`&` は逃がさずに届く。値は同じ。
- 書き出せない結果とコードを持たない誤りは `internal_error` になる。
- 信号が来たときに動いている同期の呼び出しは、35 秒のうちにコンテナを消す（5 秒だった）。

`mcpsnap` で見えた差は、引数の誤りの `details.argument` と、`get_usage`・`describe_runtime` が未知の名前を断ることだけである（`get_usage` の平文は成功の答えの中身で、`mcpsnap` は比べない）。

## 見つけた不具合（移行で閉じる）

- 大文字小文字の違う名前を受け入れていた。引数を読まない 2 本が、未知の名前を受け入れていた。
- サーバが止めたジョブを `failed` と記録していた（方針 §2.5）。`cancelled` にした。
- ジョブの panic の stack を、誤りの文に入れてクライアントに返していた。ログにだけ出すようにした。
- I/O の失敗とサーバの中の失敗を `invalid_arguments`（読めない `meta.json` は `workspace_not_found`、取り出しの置き場は `analysis_failed`）で返していた。呼び手は自分の引数の誤りと読んでしまう。`workspace_failed`・`internal_error` にした。
- 空の値を `missing_argument` で返していた（方針 §2.2）。`invalid_arguments` にした。
- `check_job` は空の `job_id` を `job_not_found` で答えていた。`invalid_arguments` にした。
- 返すのに説明書の表に無いコードがあった（`missing_argument`・`invalid_workspace_id`・`tshark_failed`・`internal_error`）。宣言だけで返していなかった `object_too_large` は消した。
- ADR-0011 の受け入れた隙間（5 秒の猶予でコンテナの後片づけが切られうる）を閉じた。
- 補足: `cancelled` はサーバの終わり（標準入力が閉じた後か信号の後）にしか起きず、stdio のこのサーバでは読める呼び出しは無い。記録を正しくするために直した。

## Consequences

- `internal/tools` に残るのは、ツール、その検査、ジョブの進み具合と答えの形（`jobs.go`）だけになる。`internal/toolerr` にはコードの定数と `ContainerFailed` だけが残る。
- 作法とジョブの管理の不具合は mcptool で一度直せば、下限を上げたときに届く。

## Alternatives considered

| 案 | 採らない理由 |
|---|---|
| `internal/job` を残す | 写しを残すことになり、取り消しの記録と stack の漏れも残る |
| `ShutdownGrace` を既定の 5 秒のままにする | ADR-0011 の隙間が残り、消している途中のコンテナが残りうる |
| やめた work_dir の綴りを、いまのとおり `work_dir_required` で答える | mcptool の読み取りは宣言した名前だけを受け付け、綴りごとの特別扱いを持たない（設計 §5.1）。スキーマと説明書は `work_dir` だけを挙げる |

## References

- 組織 ADR-031、nlink-jp/mcptool v0.1.6 `docs/ja/migration.ja.md`
- ADR-0006（裏のジョブ）、ADR-0011（プロトコル層）
