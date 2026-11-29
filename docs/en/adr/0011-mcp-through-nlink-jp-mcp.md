# ADR-0011: The MCP protocol layer becomes nlink-jp/mcp — both eras

| Field | Value |
|-------|-------|
| Status | **Accepted** (2026-11-28) |
| Date | 2026-11-28 |
| Binds | pcap-analyzer-mcp |
| Decision makers | nlink-jp maintainers |
| Triggered by | Organization ADR-030 (every MCP implementation speaks both eras and takes its protocol layer only from nlink-jp/mcp); issue nlink-jp/pcap-analyzer-mcp#2 |

## Context

`internal/mcpserver`, `internal/transport` and `internal/jsonrpc` were a hand-written stdio MCP server, ported from
data-toolbox-mcp, fixed at 2024-11-05 and speaking the legacy era only (the `initialize` handshake), so a modern-only
client of the 2026-07-28 revision could not reach it. pcap-analyzer-mcp belongs to family C (mcpserver; nlink-jp/mcp's
server-migration §1), whose reference implementation is data-toolbox-mcp (its ADR-0013). The re-measurement of the
real peers (2026-11-27, ADR-030 §7) is recorded in asn-lookup's ADR-0001: Claude Code 2.1.311, gem-agent and lagent
are all dual-era.

## Decision

Follow the common policy (nlink-jp/mcp's `docs/en/server-migration.md`, v0.3.0), with these items for this
repository:

1. **The shape seen from outside stays (policy §2).** `mcpserver.New(name, version, transport, logger)`,
   `RegisterTool`, `Tool`, `ToolHandler`, `SetInstructions`, `RequestMeta`, `WithRequestMeta` and `ContentBlock`
   stay; nothing is added. `Serve(ctx)` calls `AddTool` in registration order, then `ToolServer.Serve`. A handler's
   value becomes one JSON text block, a `*toolerr.Error` its `{code, message, details}` JSON as an isError, any other
   error its text as an isError. `req.Meta` goes into the ctx, readable through `RequestMeta` (ADR-0008).
2. **The layer's own panic recovery goes (policy §4).** A panic in a call is the module's -32603 and the server goes
   on; it used to be an isError `internal_error` result. `internal/job` keeps its recovery: a background job's panic
   is still a failed job with `internal_error`, reported by `check_job`.
3. **Transport (policy §2)**: `transport.NewStdioTransport(in, out)` stays as the holder of the two streams (`In`,
   `Out`); its 1 MiB `bufio.Scanner`, read/write code and its tests go. `internal/jsonrpc`, used only by the protocol
   layer, goes.
4. **Options (policy §2)**: `Workers` 1 (calls were served one at a time, and a synchronous whole-capture call still
   holds the ones behind it — which is why heavy tools offer `async`), `QueueDepth` 256; the logger is the one
   `internal/logging` builds (without one, `New` logs Warn and above to stderr).
5. **Behaviour that changes (policy §4)**:
   - An unknown tool is -32602 instead of -32601; `ping` gets `{}` instead of -32601.
   - `tools/*` before initialize is -32602, and so are `arguments` that is not an object.
   - A request with `"id":null` gets -32600 (it was silent, as a notification).
   - The line cap goes from 1 MiB to 16 MiB; a line over it gets one -32600 and reading goes on (see the defects).
     A blank line is no longer answered (it got -32700).
   - A failed write to stdout stops the server (it was logged and reading went on).
   - The version moves from a fixed 2024-11-05 to legacy negotiation and the modern era.
   - SIGINT and SIGTERM (`signal.NotifyContext` in `execute`) cancel the server's ctx, even mid-read: the running
     call is cancelled and `Serve` returns within the module's shutdown grace (5 s).
6. **Cancellation (policy §5)**: `notifications/cancelled` cancels a synchronous call's ctx, which ends its container
   run: the `podman run` client is killed and the container is stopped by name (see the defects), and the module sends
   no answer for the cancelled call. An `async: true` call returns its job id at once and the job runs under the
   server's lifetime ctx (ADR-0006), so cancelling the call that started it does not stop the job. When `Serve`
   returns — a signal, or EOF, after which no client can collect a result — the jobs are cancelled and serve waits up
   to 60 s for them, so each removes its container before the process exits.
   **This departs from policy §5's rule that `podman run` and the like run to their end under
   `context.WithoutCancel`.** That rule is for a command that creates state the server keeps (data-toolbox's
   long-lived container); here `podman run --rm` *is* the analysis, and running it to its end would undo every time
   limit and row limit. A run is instead named, and what a killed client leaves is removed by that name
   (`podman rm -f`), which is what the rule protects: no container nothing recorded. A cancelled
   `create_workspace` writes no `meta.json`; `extract_objects` removes its staging directory as before, now after
   the container has stopped writing to it.
7. **Dependency**: `github.com/nlink-jp/mcp` is added.
8. **Version**: minor (v0.7.0).

## Defects found (fixed in their own fix commit)

- **Killing `podman run` left the container running.** A time limit, a query that stopped at its row limit, and now
  a cancellation all end a run by cancelling the ctx of the `podman run` client. That kills the client, not the
  container: measured on 2026-11-28 (podman 6.2.1, macOS), a container whose client was killed was still up 10 s
  later, so a timed-out tshark kept its CPU, and an `extract_objects` that timed out could go on writing into a
  staging directory already removed. Every run is now named (`--name pcap-analyzer-<random>`), and a run that ended
  early is followed by `podman rm -f <name>`, apart from the cancelled ctx and bounded by 30 s. Not `podman kill`: a
  client killed about 100 ms in leaves a container only "Initialized", which `podman kill` refuses ("can only kill
  running containers"); `podman rm -f` removed it at every point tried (20, 100, 300 and 800 ms, measured). A unit
  test checks the removal for each way a run ends, and an integration test against real podman — the early
  cancellation included — fails without it.
- **Background jobs were not waited for on the way out.** At a signal or EOF the process exited while async jobs were
  still unwinding, so a job's `podman run` client died and its container stayed. serve now cancels the jobs and
  waits for them (`drainJobs`, `job.Manager.Wait`), with tests.
- **A cancellation was reported as `container_failed`.** It reached a job's record that way; callers now map a run's
  error through `toolerr.ContainerFailed`, which keeps a cancellation as itself, and the job records it as "the job
  was cancelled: the server shut down while it ran".
- **`meta.json` was written in place.** A process ended mid-write left a torn file that made the workspace
  unreadable; it is now written to a temporary name and renamed (a test checks a second write replaces the file
  rather than rewriting it).
- **A cancelled run was reported as a missing podman.** The killed client's exit code is -1, which `RunOnce` and
  `RunOnceStream` read as "podman not available". A cancellation is now returned as itself.
- **A cancelled `create_workspace` could write a workspace without its image label.** A failed image lookup is
  tolerated (the label is left empty), and a cancellation there took the same path. It now writes no `meta.json`
  (server-migration §5), with a test that fails without the fix.
- **One oversized line made the server write "parse error" without end.** `bufio.Scanner` keeps returning
  `ErrTooLong` after the first line over its buffer, and the loop answered and read again: measured against v0.6.5,
  a 1.1 MiB line produced about 200,000 lines of output in two seconds. The module answers a line over 16 MiB once
  with -32600 and reads on; a test pins it.

## Consequences

- Modern-only clients reach it too; legacy clients are answered as before.
- Tests run through the module's `client` (`internal/mcpserver`, `cmd`); a test against the three probe clients was
  added. One stand-in writes its frames itself: the oversized-line test must send a broken frame, which no client
  does; it is to be named in the ADR-030 §6 exemption request (issue nlink-jp/.github#2). The Go e2e (`e2e/`, behind its build tag) opens the binary with the module's client instead of writing the
  handshake itself.

Two gaps remain, both narrow. A synchronous call running when a signal arrives has the module's shutdown grace
(5 s) to remove its container before `Serve` returns and the process exits; a removal still running then is cut
off. And `podman rm -f` sent the instant the client dies can, in principle, precede a create the podman service
still has in flight; the measurements at 20 to 800 ms and the integration test found none left. Nothing sweeps
`pcap-analyzer-*` containers after the fact.

> Note (2026-11-29): ADR-0012 closed the first gap by setting the shutdown grace to `podman rm -f`'s bound + 5 s (35 s).
> `internal/mcpserver`, `internal/transport` and `internal/job` were also replaced by nlink-jp/mcptool in ADR-0012.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Drop `mcpserver` and register the tools on the module directly | Every tool's and test's registration would change; the thin layer leaves the tools unchanged |
| Keep the layer's panic recovery, so a panic stays an isError result | Policy §3 leaves panics to the module, whose answer every migrated server shares; the job boundary keeps its own because a job has no request to answer |
| Stop the container with `--cidfile` instead of a name | A file per run in a directory the server owns; a name is passed and used in the same process |

## References

- Organization ADR-030, ADR-025, ADR-021 §4
- nlink-jp/mcp v0.3.0: `docs/en/server-migration.md`
- data-toolbox-mcp ADR-0013 (family C's reference implementation; its `podman exec` measurement is the same finding)
- ADR-0002 (one container per call), ADR-0006 (async jobs), ADR-0008 (the work directory)
- asn-lookup ADR-0001 (the re-measured peers)
- Issue nlink-jp/pcap-analyzer-mcp#2
