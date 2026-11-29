package cmd

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcptool/serve"

	"github.com/nlink-jp/pcap-analyzer-mcp/internal/config"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/podman"
)

// One tool call at a time, and calls sent side by side wait rather than
// being refused: mcptool's defaults (one worker, a queue of 256), the values
// this server always ran with. serve.go may set no Workers or QueueDepth of
// its own; the one option it sets is ShutdownGrace, to shutdownGrace.
func TestNewServerKeepsTheDefaultsAndSetsTheGrace(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "serve.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found, grace := false, false
	ast.Inspect(file, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			for _, l := range as.Lhs {
				if sel, ok := l.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Workers" || sel.Sel.Name == "QueueDepth") {
					t.Errorf("serve.go assigns .%s; the server assumes mcptool's defaults", sel.Sel.Name)
				}
			}
		}
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		sel, ok := lit.Type.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Options" {
			return true
		}
		if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "mcptool" {
			return true
		}
		found = true
		for _, e := range lit.Elts {
			kv, ok := e.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			k, _ := kv.Key.(*ast.Ident)
			switch {
			case k == nil:
			case k.Name == "Workers" || k.Name == "QueueDepth":
				t.Errorf("newServer sets mcptool.Options.%s; the server assumes mcptool's defaults", k.Name)
			case k.Name == "ShutdownGrace":
				if v, ok := kv.Value.(*ast.Ident); ok && v.Name == "shutdownGrace" {
					grace = true
				}
			}
		}
		return true
	})
	if !found {
		t.Fatal("no mcptool.Options literal in serve.go; the test is watching nothing")
	}
	if !grace {
		t.Error("newServer does not set ShutdownGrace: shutdownGrace")
	}
}

// A call in flight at shutdown removes its container within
// podman.StopTimeout, so the grace outlasts it — the 5 s default cut it
// short (ADR-0011's residue, closed by ADR-0012).
func TestTheShutdownGraceOutlastsTheContainerRemoval(t *testing.T) {
	if shutdownGrace <= podman.StopTimeout {
		t.Errorf("shutdownGrace %v does not outlast podman.StopTimeout %v", shutdownGrace, podman.StopTimeout)
	}
}

// serve.Run gets the process's streams, the jobs as its background work,
// and the 60 s drain: on its way out it stops the jobs and waits for each to
// stop its container.
func TestServeOptionsStopAndDrainTheJobs(t *testing.T) {
	deps := newToolDeps(config.Default(), nil, "", nil)
	o := serveOptions(deps, nil)
	if len(o.Background) != 1 || o.Background[0] != serve.Background(deps.Jobs) {
		t.Errorf("Background = %v, want the jobs alone", o.Background)
	}
	if o.DrainTimeout != jobDrain || jobDrain != 60*time.Second {
		t.Errorf("DrainTimeout = %v, want 60s", o.DrainTimeout)
	}
	if o.Stdin != serveStdin || o.Stdout != serveStdout {
		t.Error("serveOptions does not hand serve.Run the process's streams")
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if serveOptions(deps, logger).Logger != logger {
		t.Error("serveOptions does not hand serve.Run the logger: the drain warning would miss the log file")
	}
}

type stopCounter struct{ stopped chan struct{} }

func (s *stopCounter) Stop() { close(s.stopped) }

// A signal stops the jobs at once, not after the shutdown grace a call in
// flight may take; while the ctx lives, they are not stopped.
func TestASignalStopsTheJobsAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &stopCounter{stopped: make(chan struct{})}
	stopJobsOnSignal(ctx, s)
	select {
	case <-s.stopped:
		t.Fatal("the jobs stopped before the signal")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case <-s.stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("the signal did not stop the jobs")
	}
}

type brokenStdin struct{}

func (brokenStdin) Read([]byte) (int, error) { return 0, errors.New("broken stdin") }

// The repository's logger is the one mcptool writes to: a protocol warning
// lands there (stderr or the configured log file).
func TestTheServerLogsThroughTheRepositorysLogger(t *testing.T) {
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))
	srv, _, err := newServer(config.Default(), nil, "", logger)
	if err != nil {
		t.Fatal(err)
	}
	_ = serve.Run(context.Background(), srv, serve.Options{Stdin: brokenStdin{}, Stdout: io.Discard})
	if !strings.Contains(log.String(), "reading stdin failed") {
		t.Errorf("log = %q, want the protocol layer's warning", log.String())
	}
}

// serve's RunE calls stopJobsOnSignal with the signal-aware command ctx and
// the jobs it serves: the helper's own test passes with the call deleted,
// which is the wiring this pins.
func TestServeStopsTheJobsOnTheSignal(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "serve.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		id, ok := call.Fun.(*ast.Ident)
		if !ok || id.Name != "stopJobsOnSignal" || len(call.Args) != 2 {
			return true
		}
		ctx, ok1 := call.Args[0].(*ast.CallExpr)
		jobs, ok2 := call.Args[1].(*ast.SelectorExpr)
		if ok1 && ok2 && jobs.Sel.Name == "Jobs" {
			if sel, ok := ctx.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Context" {
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "cmd" {
					calls++
				}
			}
		}
		return true
	})
	if calls != 1 {
		t.Errorf("serve.go calls stopJobsOnSignal(cmd.Context(), deps.Jobs) %d times; want once", calls)
	}
}
