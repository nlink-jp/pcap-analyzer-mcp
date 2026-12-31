# Client setup

> Date: 2026-07-26

## Prerequisites

```bash
make build            # → dist/pcap-analyzer-mcp
make runtime-image    # builds the tshark image locally (a few minutes, once)
./dist/pcap-analyzer-mcp doctor
```

`doctor` is the fastest way to find out whether this will work at all. Expect:

```
  [ok  ] config                 using defaults (no config file given)
  [ok  ] podman                 podman version 6.0.2
  [ok  ] podman machine         running
  [ok  ] analysis image         localhost/pcap-analyzer-runtime:latest (...), expecting tshark 4.0.17
  [ok  ] mount (default shares) /Users
  ...
```

## Registering the server

Use an absolute path — MCP clients do not resolve `~` or rely on your `PATH`.

### Claude Code

```bash
claude mcp add pcap-analyzer -- /absolute/path/to/dist/pcap-analyzer-mcp serve
```

### Claude Desktop

`~/Library/Application Support/Claude/claude_desktop_config.json` on macOS:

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

### With a configuration file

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

`PCAP_ANALYZER_MCP_CONFIG` works too. Configuration is optional: every value
has a working default, so start without one.

## Where captures and workspaces can live

On macOS podman runs inside a VM, and it can only reach paths the VM shares —
by default `/Users`, `/private/tmp`, and `/var/folders`. A capture on an
external disk or directly under `/Volumes` **cannot be analysed** until it is
copied somewhere reachable.

`doctor` does not guess at this. It attempts a real read-only mount and reports
what podman said, because `podman machine inspect` does not expose the share
list.

The same applies to `work_dir`. Somewhere under your home directory is the
straightforward choice:

```
~/pcap-workspaces/
```

## First run

Point the agent at a sample and ask it to open the capture:

```
Open samples/mixed.pcapng as a workspace under ~/pcap-workspaces and tell me
what protocols are in it.
```

The graded walkthrough in [`samples/README.md`][samples]
covers every tool in eleven stages and says what each should produce.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `container_failed` on every call | podman is not running. macOS: `podman machine start` |
| `analysis image ... not built` | `make runtime-image` |
| A capture cannot be mounted | It is outside the VM's shared paths. Copy it under `/Users` or `/private/tmp`; `doctor` will confirm |
| A capture takes minutes and the client times out | Pass `async: true` and poll `check_job`. `describe_workspace` reports `packet_count` and `file_size`, which is what to decide on |
| `payload_unavailable_truncated_capture` | The capture was recorded with a small snaplen, so the payload bytes were never written. `query_packets` and `protocol_hierarchy` still work. `list_conversations` will find nothing if the snaplen also cut the transport header, since that is where the stream index lives — it says so rather than returning a bare empty list |
| `extract_objects` reports objects under `skipped` with `operation not permitted` | The host's AV grabbed and quarantined the malware mid-write. Not a tool bug — the other objects still come back, and the skip itself is a finding. See [Field notes](field-notes.md); an AV exclusion recovers the sample but **removes protection and carries its own risk** |
| No `.exe` files come out of an `ftp-data` export | tshark's ftp-data dissector does not export binary `RETR` transfers. Unrelated to AV. A `ftp.request.command` query still yields filenames and sizes. See [Field notes](field-notes.md) |
| `job_not_found` | The server restarted. Jobs live in memory; re-run the tool |
| A rebuild seems to have no effect | The client started the server process at registration time and still holds it. `make build` replaces the file on disk but not the running process — restart the MCP server (or the client) to pick it up |
| Results feel truncated | Compare `matched` with `returned`. If `matched` is much larger, narrow the filter rather than raising `limit` |
| A call hangs for a long time | Runs are bounded by `[container.limits] timeout` (default 30m). Requests are handled in order, so a long synchronous call blocks the rest — use `async` for large captures |

### Logs

By default diagnostics go to stderr, which most clients capture. Set a file to
keep them:

```toml
[log]
level = "debug"
file = "~/.local/state/pcap-analyzer-mcp/server.log"
```

The file rotates on startup, keeping five generations, and is written `0600`.
Packet payload never appears in it at any level.

Never log to stdout: that is the JSON-RPC channel, and a stray line corrupts
the protocol.

#### Podman's log

Podman writes a container's output to its log driver as well as to the server
that started it. The server turns that off (`--log-driver=none`), so results
exist only in the tool response and, for `extract_objects`, the workspace.

Versions up to v0.8.1 did not. With journald, Podman's default, their output —
addresses, field values, reassembled stream content — stays in the journal
after the container is gone. This counts the runs that left a record, on macOS:

```bash
podman machine ssh "sudo journalctl -q -F CONTAINER_NAME" | grep -c '^pcap-analyzer-'
```

On Linux, run the `journalctl` command directly. Versions before v0.7.0 did not
name their containers, so their records are under names Podman made up and are
not in this count. journald cannot delete the records of one container: they go
when the journal's own size or age limit drops them, or with everything else
when you clear the journal.

## Using it with data-toolbox-mcp

This server no longer writes result files (ADR-0009): rows come back in the
response, bounded by `limit` and `max_bytes`, and what the bounds leave out is
counted. To run SQL over a set of packets, save the rows yourself into your
`work_dir` — one JSONL line per row, which DuckDB reads natively — then hand
that path to [data-toolbox-mcp](https://github.com/nlink-jp/data-toolbox-mcp)'s
`load_data`. It needs no allowlist entry: it reads any file you can read, minus
a fixed credential blacklist.

Filter before exporting: `load_data` copies the file it is given, so an
unfiltered export of a large capture copies the lot. Narrow with a display
filter first, and let `matched` tell you how much you are actually asking for.

## See also

- [Tips](tips.md) — the shape of an investigation, per-protocol filter recipes, reading the results
- [Field notes](field-notes.md) — AV behaviour with real malware, the risk of exclusions, and the ftp-data limitation
- [Sample captures][samples] — the eleven-step walkthrough on synthetic captures
- [Architecture](architecture.md) — trust boundaries, data flow, security model
- [ADRs](../adr/) — every design decision and its cost

[samples]: ../../../samples/README.md
