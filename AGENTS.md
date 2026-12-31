# AGENTS.md — pcap-analyzer-mcp

Navigation hints for AI agents (Claude Code, Cursor, etc.) working inside this project.

## What this project is

An MCP server (stdio, single Go binary) that analyses pcap / pcapng captures on
behalf of an LLM agent. A version-pinned tshark runs inside a rootless,
network-less container; the capture is mounted **read-only and never copied**.
Results come back in the tool response under an explicit row limit and byte
bound, with whatever the bounds leave out counted (ADR-0009). The workspace
holds only what `extract_objects` recovers.

**Status: released.** All twelve tools work; an independent security
review and a real-MCP-client pass have both been through the tree and their
findings are fixed. An eleven-stage E2E suite drives the real binary against
real podman.

## Build / test

- `make build` — never `go build` directly (writes to `dist/`, injects the version)
- `make test` — all Go unit tests
- `make test-linux` — the same suite inside a Linux container (podman/docker)
- `go test -tags integration ./internal/workspace/` — drives real podman and the analysis image (needs `make runtime-image` first)
- `go test -tags e2e ./e2e/` — drives the built binary over stdio as an MCP client would; the same eleven stages as `samples/README.md`
- `./samples/generate.sh` — regenerate the sample captures
- `make runtime-image` — builds the tshark container image (wraps `pcap-analyzer-mcp build-runtime`)
- `make build-all` — cross-compile darwin/arm64 + linux/{amd64,arm64} + windows/amd64
- `make vuln` — govulncheck over the build; `make package` runs it first and stops on a finding
- `make verify-release` — gate: notarized, fresh, runs at this version, clean linux archives (run before upload)
- `make help` — list targets

darwin is **arm64 only** (no amd64, no universal) per CONVENTIONS.md
§Release Archive Standard.

## Project structure

| Path | Role | Phase 1 track |
|------|------|---------------|
| `main.go` | Entry point, delegates to `cmd.Execute()` | A ✅ |
| `cmd/` | cobra subcommands (root / serve / build-runtime / doctor / version) | A ✅ |
| `internal/config/` | config.toml loading (explicit → env → `~/.config/pcap-analyzer-mcp/config.toml`, never the cwd), single `Validate()` path | A ✅ |
| `runtime/` | tshark image Dockerfile + `go:embed` + the static `describe_runtime` manifest | C ✅ |
| `internal/podman/` | podman CLI wrapper (build / inspect / machine / mount probe) | C ✅ |
| `internal/toolerr/` | The error codes, and `ContainerFailed`; the `{code, message, details}` error is nlink-jp/mcptool's | B ✅, ADR-0012 |
| `internal/workspace/` | Workspace creation, `meta.json`, capinfos parsing, path validation | D ✅ |
| `internal/tshark/` | tshark argument assembly and output parsing | E ✅ |
| `internal/output/` | The output contract: `max_bytes` + row limit, exact `matched`, `truncated` / `omitted_rows` | E ✅ |
| `internal/payload/` | Untrusted (self-redacting), nonce framing, object defang | G ✅ |
| `internal/tools/` | All twelve tool handlers, registered with mcptool; `jobs.go` — the async jobs on `mcptool/job` (`NewJobs`, `submit`) and `check_job`'s answer (`statusOf`) | E ✅, G ✅, ADR-0012 |
| `samples/` | Synthetic captures + `generate.sh` + the graded walkthrough | H ✅ |
| `e2e/` | Dummy MCP client + eleven scenario stages (build tag `e2e`) | H ✅ |
| `internal/logging/` | Log file with startup rotation; payload never reaches it | Phase 2 ✅ |
| `docs/{en,ja}/` | RFP, ADR-0001–0012, architecture, phase1-plan, tips, field-notes | Phase 0/1 ✅ |

## ADR cheat sheet

- **ADR-0001**: tshark is the backend. Display filters pass through from the agent verbatim. Zeek is deferred, and adopting it would mean *new tools*, not a backend swap.
- **ADR-0002**: Containers are **ephemeral, one per `podman run --rm` per call**. No persistent container, no `podman exec`, no orphan scanning. tshark is stateless, so there is nothing to persist.
- **ADR-0003**: Lean image — `debian:12-slim` (digest-pinned) + `tshark` only, 274MB. No DuckDB, no Python, therefore **no parquet**; exports are JSONL / CSV. The dumpcap binary is deleted, so the image cannot capture.
- **ADR-0004**: **1 pcap : 1 workspace.** The capture file itself is mounted `ro` at the fixed path `/evidence/capture` and never copied. The work directory is an argument, not config. (Its `allowed_paths` clause is superseded by ADR-0008.)
- **ADR-0008**: The argument is **`work_dir`** — the absolute path of a directory the caller can read back — resolved from the argument, then the request's `_meta`, then an error. No server-owned default. `allowed_paths` is **deleted**; `pcap_path` may be anywhere except a fixed in-code blacklist of credential locations, which is a floor, not a boundary.
- **ADR-0005**: Output contract — bound in **bytes not rows**, response shape invariant, `matched` always returned. (Its file-mediated half is withdrawn by ADR-0009.)
- **ADR-0009**: **No file-mediated results.** Rows come back in the response under `limit` + `max_bytes`; what the bounds leave out is counted (`truncated`, `omitted_rows`, `note`) and `matched` stays exact. A server cannot know the caller's context window — spilling a large response to disk is the runtime's job. `work_dir` stays for extracted objects, whose product *is* a file.
- **ADR-0006**: Async for heavy tools only (`create_workspace`, `protocol_hierarchy`, `list_conversations`, `query_packets`, `extract_objects`). Validation stays synchronous. Jobs are in-memory; `job_not_found` means "just re-run it".
- **ADR-0007**: Payload safety, all four in the same commit as the payload code — nonce XML isolation with the framing **first**, defang to `<sha256>.bin` mode 0600, payload never logged, ranged reads via `offset`/`length`.

## Tool surface (12)

`get_usage` · `create_workspace` · `describe_workspace` · `list_workspaces` ·
`delete_workspace` · `describe_runtime` · `protocol_hierarchy` ·
`list_conversations` · `query_packets` · `follow_stream` · `extract_objects` ·
`check_job`

`describe_workspace` is the free one — it reads the `capinfos` cache and starts
no container. Expect it to be the most-called tool.

The MCP `instructions` a client receives when it opens the server are `tools.Instructions` in
`internal/tools/usage.go`, set by `newServer` in `cmd/serve.go` (the only place
the served server is built). They state the work-directory contract and point
at `get_usage`. The tools that take no `work_dir` are named through the
`toolsWithoutWorkDir` constant, and `internal/tools/instructions_test.go` holds
that list to the schemas in both directions and every tool name in the text to
`(*Deps).all()` — adding a tool without `work_dir`, or renaming one the text
mentions, fails the tests until the instructions are updated.

## Gotchas

- **`-z conv,tcp` does not carry `tcp.stream`** — confirmed against tshark 4.0.17. Its row order does not even match stream order, so there is no way to recover the index from it. `list_conversations` is the entry point to `follow_stream`, so build it from `-T fields -e tcp.stream ...` with server-side aggregation.
- **Truncated captures.** A capture taken with a small snaplen has no payload. `truncated` comes from capinfos' *inferred* limits, never the file header — `editcap -s 40` leaves the header at `(not set)`. Surface it from `describe_workspace` and return `payload_unavailable_truncated_capture` *before* running a payload tool, or the agent will read the empty result as a transient failure and retry forever.
- **`capinfos -T -m -Q` with selected fields**, not `-M` — `-M` only affects long reports. `-Q` quotes values so `encoding/csv` reads them. Never select `-k` (comment): it contains newlines. And `capinfos` does **not** report pcapng ISB drop counts, so `dropped_packets` is out of v1.
- **The image build never uses the layer cache** (`podman build --no-cache`, ADR-0003 amendment v0.6.3). The embedded Dockerfile does not change between rebuilds, so with the cache `build-runtime --force` reused the first apt layer and never took a Debian security update (CVE-2026-111497's `libbrotli1` stayed vulnerable). `TestBuildBypassesLayerCache` holds it. The Dockerfile also runs `apt-get upgrade -y` before installing tshark, because libraries tshark runs over capture data (zlib, liblzma, gnutls, ...) are already in the base image and installing tshark alone never upgrades them; `TestDockerfileUpgradesBaseBeforeInstall` holds that. The digest pins the Debian release, not each package — tshark is re-resolved from bookworm on every rebuild, so re-check `TsharkVersion` if Debian ever rebases wireshark in bookworm.
- **Debian's `tshark` package prompts via debconf** about setuid dumpcap. Non-interactive install plus `debconf-set-selections` setting it to false — and note that this leaves the dumpcap binary in place, which is why the Dockerfile deletes it.
- **tshark warns when run as root.** The image runs as `USER 1000`.
- **macOS virtiofs.** Captures outside the machine's shares cannot be mounted. `podman machine inspect` does not expose the share list, so `doctor` finds out by attempting a real read-only mount.
- **Podman Machine memory.** 4GB default is not enough for a full pass over a large capture; 8GB recommended.
- Time values are returned as **epoch plus UTC ISO-8601**, never local-formatted.
- **`CountArgs` must emit a header row.** The same reader parses queries and the count pass; without `-E header=y` the first packet is eaten as column names and every `matched` is one short. There is a regression test.
- **A row limit kills the container on purpose.** `StreamResult.Stopped` says so — treat a non-zero exit as tshark's fault only when `Stopped` is false, or every limited query reports a container failure.
- **Killing `podman run` does not stop the container.** Cancelling its ctx kills the podman client and leaves the container running (measured 2026-11-28, podman 6.2.1 on macOS: still up 10 s later). Every run is named (`--name pcap-analyzer-<random>`), and an early stop, a time limit or a cancellation ends with `podman rm -f <name>`, run apart from the cancelled ctx (ADR-0011). Not `podman kill`: a client killed ~100 ms in leaves a container only "Initialized", which kill refuses (measured). `internal/podman/integration_test.go` fails without either.
- **serve drains the background jobs on its way out.** `serve.Run` stops the job manager once `Serve` returns — a signal or EOF — and waits up to `jobDrain` (60 s), so each cancelled run removes its container before the process exits (`serveOptions`); a signal stops them at once (`stopJobsOnSignal`), so a runner freed during the grace starts no queued job. A call in flight gets `shutdownGrace` (`podman.StopTimeout` + 5 s) to do the same; do not lower it below the removal bound (ADR-0012 closed ADR-0011's 5 s gap). The signals stay caught for the whole command by `root.go`'s `execute`, so a second one during the drain is absorbed — `serve.Run` lets go of its own hold, and without the outer one the process would end before the containers are removed.
- **A cancellation is not a soft failure** (server-migration §5). `notifications/cancelled` cancels a synchronous call; `RunOnce`/`RunOnceStream` return the ctx's error (not `ErrNotInstalled` for the killed client's -1), callers map it through `toolerr.ContainerFailed` (a cancellation stays itself, and a job records it as cancelled), and `workspace.Create` writes no `meta.json` once cancelled. `meta.json` is written to a temporary name and renamed.
- **The MCP protocol is nlink-jp/mcp's and the tool conventions nlink-jp/mcptool's** (ADR-0011, ADR-0012; organization ADR-030, ADR-031). Nothing here handles `initialize`, `server/discover`, argument decoding or the error shape; tests open the server built with the real `Register` through mcptool's `tooltest`, and the e2e client with the module's `client`. A panic in a call is the module's -32603; mcptool's job manager recovers a panic in a background job, which `statusOf` answers as `internal_error` — the stack goes to the log, never to the client.
- **Every `podman run` passes `--log-driver=none`** (`noLog`). Podman copies a container's output to its log driver, and `--rm` leaves that copy in the journal — packet contents included (measured 2026-12-31, ADR-0007). A new kind of run needs it too; `TestNoRunLeavesItsOutputInPodmansLog` lists the existing ones.
- **`rows` is a pointer.** An empty result must serialize as `[]`; under `omitempty` a plain slice vanishes and becomes indistinguishable from a result that carried no rows for another reason.
- **Background jobs must not inherit the request context.** It is cancelled the moment the job id is returned; they run under the job manager's own ctx, which `serve.Run` stops on the way out. A stopped job returns the cancellation (`toolerr.ContainerFailed` keeps it) and reads `cancelled`.
- **Payload must stay inside `payload.Untrusted`.** It redacts in `String`/`LogValue`, so nothing leaks through a log line or an error. `Reveal()` is the only way out — grep for it to audit every such site.
- **Never store an object under a name from the wire.** tshark writes `object1.text%2fplain` at 0644; `payload.Defang` renames to `<sha256>.bin` at 0600.
- **A ranged read is not a memory bound.** `follow_stream` streams tshark's output under `follow_max_reassembly_bytes`; buffering first and windowing after would let a multi-gigabyte stream through anyway.
- **Every container run needs a timeout.** `RunOnceOpts.Timeout` is populated from config in `runOpts`; a run without one can hang the server, because requests are handled in order.
- **The server handles requests serially.** A synchronous whole-capture call blocks everything else including `check_job` — which is why heavy tools offer `async`, and why the timeout matters.
- **stdout is the protocol channel.** All logging goes to stderr; a stray `fmt.Println` corrupts the JSON-RPC stream.
- **`operation not permitted` in an `extract_objects` skip reason is the host's antivirus**, not us — it quarantines the sample mid-write. Per-object failures are skipped and recorded, never fatal (this was a real defect through v0.1.1: one quarantined object threw away the benign ones too). Defang covers accidental execution and filename-borne attacks, **not** detection: AV matches content, and that detection is a true positive, so suppressing it would be evasion. Recovering the quarantined bytes needs an AV exclusion on the workspace, which **removes protection and leaves live malware unquarantined** — see `docs/{en,ja}/reference/field-notes*.md` before recommending it.
- **`ftp-data` never exports binary `RETR` transfers** — confirmed against tshark 4.0.17, and the Wireshark GUI does the same. Only ASCII-mode transfers come out. Recover names/sizes from `ftp.request.command` / `SIZE` responses, and the bytes via `follow_stream`.
- **The path judgement is nlink-jp/pathguard's, not this repository's.** `mcptool/workdir` takes `_meta` and carries pathguard's errors onto mcptool's (ADR-0010, ADR-0012). Do not add a location list or a name comparison here; a fix to the judgement is a pathguard release and a dependency bump.
- **Whether a capture exists never changes the answer.** `workspace.ResolveInput` places `pcap_path` first (`workdir.Where` = `pathguard.Where`, the end of the walk: every link followed, a dangling one by its target) and judges it there, as given and as placed (`refused`), before `EvalSymlinks(where)` asks whether it exists; if it then resolves elsewhere it is judged again. A refusal names the path only as given — no `resolved` in its details: the place differs when an entry on the way is a link. A missing credential file used to answer `pcap_unreadable` and an existing one `path_not_allowed`. Do not give a path that does not resolve a branch of its own, and do not stat before the floor (ADR-0010, amendment v0.6.1). `TestExistenceIsNotRevealed` (internal/tools) compares the whole `create_workspace` answer for a path with and without its file; `TestPlacementCorners` pins a link climbing past a file and a loop. Five mutations were all caught by assertion.
- **`workdir.Resolver` is built in exactly one place** — `workDirResolver()` in `cmd/tools_wiring.go`, reached only through `newToolDeps`, with `workdir.New(pgwd.Options{Protected: <each of serverOwnedDirs(cfgPath) as pathguard.ServerDir>, RequiredHint: workDirRequiredHint})`; all twelve tools read `Deps.WorkDir`. It protects this server's own config directories (organization ADR-021 §4): `~/.config/pcap-analyzer-mcp` — which `config.ResolvePath` also searches, so `configDir()` in `cmd` delegates to `config.ConventionalDir()` rather than repeating the path — plus `filepath.Dir` of whatever `config.ResolvePath` says is being read. There is no state directory — workspaces live under the caller's `work_dir`, captures are mounted `ro`, results come back in the response. The log file's directory is deliberately **not** denied: it is operator-chosen and routinely broad (`/tmp`, `~/Library/Logs`), and denying a tree that wide would refuse work directories callers legitimately use. A zero `workdir.Resolver{}` refuses every call, and so does an empty server directory; tests build one with `workdir.New`. The workspace directory is judged too: `workspace.NewManager(cfg, runner, check)` takes `workdir.Resolver.CheckBeneath`, and `Create` and `Load` (hence `PreviewDelete` and `Delete`) judge `<work_dir>/<workspace_id>` first — `work_dir=~/.config` with `workspace_id=gh` is `~/.config/gh`. A Manager without a check refuses every workspace.

## Conventions (organization-wide)

https://github.com/nlink-jp/.github/blob/main/CONVENTIONS.md — tests are
mandatory, docs move with behaviour (README.md **and** README.ja.md in the same
commit), commits are small and typed.
