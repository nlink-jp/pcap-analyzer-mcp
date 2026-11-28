package cmd

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/nlink-jp/mcp"
	"github.com/nlink-jp/mcp/client"

	"github.com/nlink-jp/pcap-analyzer-mcp/internal/config"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/tools"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/transport"
)

// openOver opens the server at the other end of out/in with nlink-jp/mcp's
// client, the way a dual-era MCP client does (server-migration §6).
func openOver(t *testing.T, out io.Reader, in io.WriteCloser) *client.Client {
	t.Helper()
	conn, err := client.NewLineConn(out, in, func() { _ = in.Close() }, client.LineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl, err := client.Open(ctx, conn, client.Options{Client: mcp.Implementation{Name: "test", Version: "0"}})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return cl
}

// isolate keeps the developer's config out of the test: a home of its own,
// no config path from the environment, and an empty config file for serve.
func isolate(t *testing.T) string {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv(config.EnvConfigPath, "")
	cfgFile := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgFile
}

// The layer this test observes is the wiring: newServer, which serve's RunE
// calls to build the server it runs. That the instructions text is right is
// internal/tools' business, and that SetInstructions reaches what a client
// opens is internal/mcpserver's; neither notices a served binary that never
// calls SetInstructions, which is the defect caught here.
func TestServedServerSendsTheInstructions(t *testing.T) {
	isolate(t)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv, _ := newServer(context.Background(), config.Default(), nil, "",
		transport.NewStdioTransport(inR, outW), nil)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(context.Background()); _ = outW.Close() }()
	cl := openOver(t, outR, inW)
	if got := cl.Instructions(); got != tools.Instructions {
		t.Errorf("the served server's instructions are %q, want tools.Instructions", got)
	}
	_ = cl.Close()
	if err := <-done; err != nil {
		t.Errorf("Serve: %v", err)
	}
}

// serveArgs runs serve with the given config on the next execute. cobra
// hands a subcommand the root's context only while the subcommand has none,
// so the context an earlier execute left on serve is cleared afterwards:
// otherwise the next run would inherit a context already cancelled.
func serveArgs(t *testing.T, cfgFile string) {
	t.Helper()
	rootCmd.SetArgs([]string{"serve", "--config", cfgFile})
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		var none context.Context
		serveCmd.SetContext(none)
	})
}

// withStreams hands serve the given stdin and stdout.
func withStreams(t *testing.T, in io.Reader, out io.Writer) {
	t.Helper()
	origIn, origOut := serveStdin, serveStdout
	serveStdin, serveStdout = in, out
	t.Cleanup(func() { serveStdin, serveStdout = origIn, origOut })
}

// SIGINT and SIGTERM end the server through its ctx, even while stdin is
// open (server-migration §2), and both are the ones registered.
func TestASignalEndsTheServer(t *testing.T) {
	cfgFile := isolate(t)
	orig := notifyContext
	t.Cleanup(func() { notifyContext = orig })
	var registered []os.Signal
	notifyContext = func(parent context.Context, sigs ...os.Signal) (context.Context, context.CancelFunc) {
		registered = sigs
		ctx, cancel := context.WithCancel(parent)
		go func() { time.Sleep(100 * time.Millisecond); cancel() }() // the signal arrives
		return ctx, cancel
	}
	inR, inW := io.Pipe()
	defer func() { _ = inW.Close() }()
	withStreams(t, inR, io.Discard)
	serveArgs(t, cfgFile)
	done := make(chan error, 1)
	go func() { done <- execute() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("execute: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not end on the signal")
	}
	for _, want := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		if !slices.Contains(registered, want) {
			t.Errorf("%v is not among the signals that end the server: %v", want, registered)
		}
	}
}

// What serve runs opens with nlink-jp/mcp's client in the modern era, lists
// get_usage among its tools, and returns nil once stdin ends.
func TestServeOpensWithTheModuleClient(t *testing.T) {
	cfgFile := isolate(t)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	withStreams(t, inR, outW)
	serveArgs(t, cfgFile)
	done := make(chan error, 1)
	go func() { done <- execute(); _ = outW.Close() }()
	cl := openOver(t, outR, inW)
	if cl.Era() != mcp.EraModern || cl.Server().Name != "pcap-analyzer-mcp" {
		t.Errorf("era %v, server %+v", cl.Era(), cl.Server())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	list, err := cl.ListTools(ctx)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	if !slices.ContainsFunc(list.Tools, func(tl client.Tool) bool { return tl.Name == "get_usage" }) {
		t.Errorf("get_usage is not listed: %+v", list.Tools)
	}
	_ = cl.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("execute after EOF: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not end when stdin closed")
	}
	_ = outR.Close()
}

// fakeJobs records the order of the cancellation and the wait.
type fakeJobs struct{ cancelled, waitedAfterCancel bool }

func (f *fakeJobs) Wait(time.Duration) bool { f.waitedAfterCancel = f.cancelled; return true }

// On its way out serve cancels the jobs and then waits for them, so each
// cancelled run stops its container before the process exits.
func TestDrainJobsCancelsThenWaits(t *testing.T) {
	f := &fakeJobs{}
	drainJobs(func() { f.cancelled = true }, f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if !f.cancelled || !f.waitedAfterCancel {
		t.Errorf("cancelled %v, waited after the cancellation %v", f.cancelled, f.waitedAfterCancel)
	}
}
