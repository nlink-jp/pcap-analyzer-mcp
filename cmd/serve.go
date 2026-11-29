package cmd

import (
	"context"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/nlink-jp/mcptool"
	"github.com/nlink-jp/mcptool/serve"
	"github.com/spf13/cobra"

	"github.com/nlink-jp/pcap-analyzer-mcp/internal/config"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/logging"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/podman"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/tools"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the MCP stdio server",
	Long: `Start the MCP server on stdio.

Transport is stdio only; HTTP/SSE is out of scope (architecture.md §8).`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}

		// stdout is the protocol channel; diagnostics go to stderr, or to
		// log.file when one is configured. Anything printed to stdout by
		// accident corrupts the JSON-RPC stream.
		logger, closer, err := logging.New(cfg.Log)
		if err != nil {
			return err
		}
		if closer != nil {
			defer closer.Close()
		}

		srv, deps, err := newServer(cfg, podman.New(), configPath, logger)
		if err != nil {
			return err
		}
		logger.Info("serving", "version", Version, "image", cfg.Container.Image)
		stopJobsOnSignal(cmd.Context(), deps.Jobs)
		// serve.Run returns nil for EOF and for SIGINT/SIGTERM. On its way out
		// it waits up to the shutdown grace for the calls in flight — each
		// removes its container then — and stops the background jobs, waiting
		// up to jobDrain for each to stop its container before the process
		// exits; a client that closed stdin can no longer collect a result, so
		// EOF stops them as a signal does (ADR-0012).
		return serve.Run(cmd.Context(), srv, serveOptions(deps, logger))
	},
}

// stopJobsOnSignal stops the jobs as soon as ctx — the signal-aware command
// ctx — ends, as the jobs' own ctx did before ADR-0012. serve.Run stops them
// only once Serve has returned, which a call in flight may hold off for the
// whole shutdown grace; in that time a runner set free would take a queued
// job and start a container only to remove it in the drain. serve.Run's own
// Stop afterwards is a no-op. On EOF ctx does not end, and serve.Run stops
// them.
func stopJobsOnSignal(ctx context.Context, jobs interface{ Stop() }) {
	go func() {
		<-ctx.Done()
		jobs.Stop()
	}()
}

// serveStdin and serveStdout are the process's streams; tests stand in for
// them.
var (
	serveStdin  io.Reader = os.Stdin
	serveStdout io.Writer = os.Stdout
)

// jobDrain bounds how long the server waits, on its way out, for stopped
// jobs to stop their containers.
const jobDrain = 60 * time.Second

// shutdownGrace is how long a call in flight at shutdown gets to finish: it
// removes its container within podman.StopTimeout (`podman rm -f`), and was
// cut at the module's 5 s default (ADR-0011's accepted residue, closed by
// ADR-0012).
const shutdownGrace = podman.StopTimeout + 5*time.Second

// serveOptions are serve.Run's options: the process's streams, the jobs as
// the background work to stop and drain, and the drain bound.
func serveOptions(deps *tools.Deps, logger *slog.Logger) serve.Options {
	return serve.Options{
		Stdin:        serveStdin,
		Stdout:       serveStdout,
		Background:   []serve.Background{deps.Jobs},
		DrainTimeout: jobDrain,
		Logger:       logger,
	}
}

// newServer builds the MCP server exactly as serve runs it: the instructions a
// client's model reads, and every tool wired to the deps newToolDeps
// assembles. mcptool's defaults (one call at a time, a queue of 256) are the
// values this server always ran with; only the shutdown grace is its own.
func newServer(cfg config.Config, pc tools.ContainerRunner, cfgPath string, logger *slog.Logger) (*mcptool.Server, *tools.Deps, error) {
	srv, err := mcptool.New(mcptool.Info{Name: "pcap-analyzer-mcp", Version: Version, Instructions: tools.Instructions},
		mcptool.Options{Logger: logger, ShutdownGrace: shutdownGrace})
	if err != nil {
		return nil, nil, err
	}
	deps := newToolDeps(cfg, pc, cfgPath, logger)
	if err := tools.Register(srv, deps); err != nil {
		return nil, nil, err
	}
	return srv, deps, nil
}

func init() {
	rootCmd.AddCommand(serveCmd)
}
