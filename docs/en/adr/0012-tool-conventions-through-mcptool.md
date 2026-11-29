# ADR-0012: The tool conventions come from nlink-jp/mcptool

| Item | Value |
|-------|-----|
| Status | **Accepted** (2026-11-29) |
| Date | 2026-11-29 |
| Binds | pcap-analyzer-mcp |
| Decision makers | nlink-jp maintainers |
| Triggered by | Organization ADR-031 (the MCP tool conventions live in one module, and servers stop copying them). Issue nlink-jp/pcap-analyzer-mcp#3 |

## Context

ADR-0011 moved the protocol layer onto nlink-jp/mcp. The conventions above it were still the copy taken from data-toolbox-mcp:

- `internal/mcpserver` and `internal/transport` (the copy of results and errors, and the stream holder)
- `internal/workdir` (`NewResolver(serverDirs…)`)
- `decode` (encoding/json's reading)
- `internal/toolerr`'s `Error` type
- `internal/job` (background analyses: `[jobs] max_concurrent` runners and a queue, at most 64 live jobs)
- the serving glue (`drainJobs`)

There are 12 tools. ADR-0011 left one accepted gap. A synchronous call running when a signal arrives had to remove its container within the module's shutdown grace (5 s). That is shorter than the bound on `podman rm -f` (30 s), so a removal could be cut off midway.

## Decision

Follow mcptool's migration policy (`docs/en/migration.md`, through v0.1.6).

1. **Registering the tools (policy §2.1)**: `tools.Register(ms, d)` registers `get_usage` and `describe_runtime`, which take no arguments, with `mcptool.AddNoArgs`, and the other 10 with `mcptool.Add`, and returns an error. The registration table (`registration`) stays; its handlers become typed functions. The schemas stay as they are. `internal/mcpserver` and `internal/transport` go.
2. **The error type (policy §1)**: `internal/toolerr` keeps only the code constants and `ContainerFailed` (which returns a cancellation as itself). `workspace_failed` is added; `object_too_large`, which nothing returns, goes.
3. **Handlers and errors (policy §2.2)**:

   | Case | Now | From here | details |
   |---|---|---|---|
   | A required argument left out (or `null`) | `missing_argument` (each tool's own wording), or it reached the handler and became another error | mcptool's `missing_argument` (`missing required argument "…"`) | `argument: <name>` |
   | An empty `workspace_id`, `pcap_path` or `protocol` (`extract_objects`) | `missing_argument` | `invalid_arguments` (the message stays) | `argument: <name>` |
   | A negative `stream`, `offset`, `length` or `limit`; a `transport` or `protocol` other than `tcp`/`udp`; an extraction `protocol` not supported; `fields` tshark does not know | `invalid_arguments` (no details; `fields` had only `invalid_fields`) | `invalid_arguments` (the message stays) | `argument: <name>` (other details stay) |
   | `check_job`'s `job_id` empty or blank | `job_not_found` | `invalid_arguments` ("job_id is required") | `argument: "job_id"` |
   | An unknown name, a name in another case, a wrong type | `invalid_arguments` (encoding/json's wording; a name in another case passed) | `invalid_arguments` (mcptool's wording) | `argument: <name>` |
   | A retired work_dir spelling (`workspace_root` and the others) | `work_dir_required`, naming the new one | an unknown name (`invalid_arguments`); mcptool design §5.1 | `argument: <name>` |
   | An argument given to `get_usage` or `describe_runtime` | answered without reading it | `invalid_arguments` | `argument: <name>` |

4. **Codes put right (defects of the same copy)**:
   - These came back as `invalid_arguments` (extraction as `analysis_failed`): a workspace directory that cannot be created, read or removed; a `meta.json` that cannot be written; an extraction staging directory that cannot be created; an object store that cannot be created or read. The caller did nothing wrong, so they are `workspace_failed`.
   - A `meta.json` that is there but cannot be read (permission, an I/O error) came back as `workspace_not_found`. It is `workspace_failed`. These stay `workspace_not_found`, since the caller named the wrong id and no retry mends it: a missing file, a `<work_dir>/<workspace_id>` that is a plain file (ENOTDIR), a `meta.json` that is a directory (asked of `Stat`, since each OS fails the read differently), a corrupt file, and a newer schema.
   - These came back as `invalid_arguments`: a row that cannot be encoded as JSON, the staging directory's fixed name, and a `work_dir` that cannot be made absolute. They are failures inside the server, so they are `internal_error`.
5. **`get_usage` (mcptool design §5.1)**: the answer becomes plain text. The content stays `usageDoc`, written out with a heading per section and one line per entry (`usageText`; a map's entries in name order). It returned the map itself as JSON before. The error table gains rows for `invalid_arguments` (how to read the argument's name), `missing_argument`, `invalid_workspace_id`, `workspace_failed`, `tshark_failed` and `internal_error`, and its test reads `toolerr`'s source.
6. **work_dir (policy §2.4)**: the resolver is built in `cmd`'s `workDirResolver` as `mcptool/workdir.New(pgwd.Options{Protected: …, RequiredHint: …})`. The protected places (each of `serverOwnedDirs` as a `pathguard.ServerDir`) and the `RequiredHint` sentence stay. `internal/workdir` goes.
7. **Jobs (policy §2.5)**:
   - `internal/job` becomes `NewJobs` in `internal/tools/jobs.go`: a `job.Manager[Progress]` with `Runners: [jobs] max_concurrent` and `MaxLive: 64`. The queue, the limit of 64 live jobs and the 32 finished jobs kept are as now.
   - Progress (`phase`, `rows`, `note`) is reported as a `Progress`. The work reports `reading` once it runs, as the job did when it left the queue.
   - A job the server stops is `cancelled`; it was recorded as `failed`. Its `error` message ("the job was cancelled: …", "server shut down before the job started") and code (`analysis_failed`) stay.
   - `check_job`'s answer is built by `statusOf`. Its fields (`job_id`, `tool`, `state`, `progress`, `result`, `error`, `started_at`, `finished_at`) and the UTC times stay as they are.
   - A panic in a job stays `internal_error` ("the server hit a bug running this job: …"). The error used to carry the stack to the client; the stack now goes only to the server's log (mcptool's job manager clips the value to 128 bytes).
   - A job that is not accepted is answered `analysis_failed`, as now: the limit of 64, and after the stop.
8. **Serving (policy §2.3)**: `serve` builds the server in `newServer` with `mcptool.New` and runs it with `serve.Run(cmd.Context(), …)`.
   - The jobs are `serve.Options.Background`, and `DrainTimeout` stays at 60 s (`serveOptions`).
   - `mcptool.Options.ShutdownGrace` is `shutdownGrace` (`podman.StopTimeout` + 5 s = 35 s). A synchronous call running when a signal arrives finishes removing its container within `podman rm -f`'s bound. This closes ADR-0011's first gap. From the signal to the end now takes at most 35 s + 60 s.
   - SIGINT and SIGTERM are held by `root.go`'s `execute` for the whole command, as now. `serve.Run` releases its own hold once `Serve` returns, but the outer one stays, so a second signal during the drain cannot end the process before the containers are removed (the case voice-studio-mcp's verification found).
   - `Deps.ServerCtx` goes. Background analyses run under the job manager's ctx.
   - A signal stops the jobs at once (`stopJobsOnSignal`, as the jobs' ctx was cancelled by a signal before). `serve.Run` stops them only once `Serve` returns, which a call in flight can hold off for the whole 35 s grace; in that time a freed runner would take a queued job and start a container only to remove it in the drain. At the end of input the signal ctx does not end, and `serve.Run` stops them.
9. **Tests (policy §5)**: the existing tests' `call` now opens a server built with the real `Register` through `tooltest` and calls through it. Added:
   - The three probes and the schema contract; every tool's refusal of an unknown name and of a name in another case; argument errors compared whole.
   - `check_job`'s answer state by state (times given in another zone are answered in UTC); the message of a refused job; `cancelled` on a stop; a real panic answered `internal_error`; at most `max_concurrent` jobs running; 32 finished jobs kept; a signal stopping the jobs at once (and, by AST, that `serve` makes the call).
   - `get_usage` being plain text with every section, and its table naming every code (read from the source).
   - `workspace_failed` for an unreadable `work_dir` and `meta.json`, and `workspace_not_found` for an id naming a plain file and a `meta.json` that is a directory.
   - `serve.Options`; the defaults and `ShutdownGrace` (AST); the grace outlasting the container removal; the log route.
   - With real podman, `-tags integration` (`internal/podman`, `internal/workspace`) and `-tags e2e` (the `dist/` binary, eleven stages) pass. The e2e client gains `CallText` for the plain-text `get_usage`.
   - Before and after were compared with `mcpsnap` v0.1.6 (before: v0.7.0; after: the `dist/` binary; both with HOME cut off).
10. **Dependencies**: `github.com/nlink-jp/mcptool` v0.1.6 is added. `github.com/nlink-jp/mcp` becomes v0.4.0.
11. **Version**: a minor bump (v0.8.0).

## Changes visible from outside (from mcptool's detailed design §5.1)

- Argument errors carry `details.argument`. A required one left out is `missing_argument`; an empty one is `invalid_arguments` (the table in 3). A name in another case is refused. The two tools that read no argument refuse an unknown name.
- `get_usage` answers plain text.
- A job the server stops is `cancelled` (it was `failed`). A job's panic no longer carries the stack in its error.
- I/O failures are `workspace_failed`, and failures inside the server `internal_error` (item 4).
- `<`, `>` and `&` arrive unescaped. The values are the same.
- A result that cannot be encoded, and an error with no code, are `internal_error`.
- A synchronous call running when a signal arrives removes its container within 35 s (it was 5 s).

The only differences `mcpsnap` showed are the argument errors' `details.argument` and `get_usage` and `describe_runtime` refusing an unknown name. (`get_usage`'s plain text is the content of a successful answer, which `mcpsnap` does not compare.)

## Defects found (closed by the migration)

- A name in another case was accepted. The two tools that read no argument accepted an unknown name.
- A job the server stopped was recorded as `failed` (policy §2.5). It is `cancelled`.
- A job's panic sent its stack to the client in the error message. The stack now goes only to the log.
- I/O failures and failures inside the server came back as `invalid_arguments` (an unreadable `meta.json` as `workspace_not_found`, the extraction store as `analysis_failed`), which a caller reads as its own mistake. They are `workspace_failed` and `internal_error`.
- Empty values came back as `missing_argument` (policy §2.2). They are `invalid_arguments`.
- `check_job` answered an empty `job_id` with `job_not_found`. It is `invalid_arguments`.
- Codes returned but missing from the manual's table (`missing_argument`, `invalid_workspace_id`, `tshark_failed`, `internal_error`). `object_too_large`, declared and never returned, is gone.
- ADR-0011's accepted gap (the 5 s grace could cut a container removal short) is closed.
- Note: `cancelled` happens only at the server's end (after stdin closed or a signal); on this stdio server no call can read it. It is fixed so the record is right.

## Consequences

- What remains in `internal/tools` is the tools, their checks, and the jobs' progress and answer shape (`jobs.go`). `internal/toolerr` keeps only the code constants and `ContainerFailed`.
- A defect in the conventions or the job manager is fixed once in mcptool and arrives when the floor is raised.

## Alternatives considered

| Option | Why not |
|---|---|
| Keep `internal/job` | It keeps a copy, and with it the wrong cancellation record and the stack leak |
| Leave `ShutdownGrace` at the 5 s default | ADR-0011's gap stays, and a container being removed can be left behind |
| Keep answering a retired work_dir spelling with `work_dir_required` | mcptool's reader accepts only the declared names and treats no spelling specially (design §5.1). The schemas and the manual name only `work_dir` |

## References

- Organization ADR-031; nlink-jp/mcptool v0.1.6 `docs/en/migration.md`
- ADR-0006 (background jobs), ADR-0011 (the protocol layer)
