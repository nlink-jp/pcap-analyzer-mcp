package cmd

import (
	"context"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/nlink-jp/pcap-analyzer-mcp/internal/config"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/job"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/logging"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/mcpserver"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/podman"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/tools"
	"github.com/nlink-jp/pcap-analyzer-mcp/internal/transport"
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

		// Background jobs must outlive the request that started them, so they
		// run under a ctx of their own beneath the command's rather than a
		// request one. Once Serve returns they are cancelled and drained, so
		// each stops its container before the process exits.
		jobCtx, cancelJobs := context.WithCancel(cmd.Context())
		srv, jobs := newServer(jobCtx, cfg, podman.New(), configPath,
			transport.NewStdioTransport(serveStdin, serveStdout), logger)

		logger.Info("serving", "version", Version, "image", cfg.Container.Image)
		// Serve returns nil for EOF and for a signal's cancellation.
		err = srv.Serve(cmd.Context())
		drainJobs(cancelJobs, jobs, logger)
		return err
	},
}

// serveStdin and serveStdout are the process's streams; tests stand in for
// them.
var (
	serveStdin  io.Reader = os.Stdin
	serveStdout io.Writer = os.Stdout
)

// jobDrain bounds how long the server waits, on its way out, for cancelled
// jobs to stop their containers.
const jobDrain = 60 * time.Second

// drainJobs cancels the jobs and waits for them to unwind. A client that
// closed stdin can no longer collect a job's result, so EOF cancels them as a
// signal does.
func drainJobs(cancel context.CancelFunc, jobs interface{ Wait(time.Duration) bool }, logger *slog.Logger) {
	cancel()
	if !jobs.Wait(jobDrain) {
		logger.Warn("cancelled jobs did not finish within the drain bound", "bound", jobDrain)
	}
}

// newServer builds the MCP server exactly as serve runs it: the instructions a
// client's model reads, and every tool wired to the deps newToolDeps
// assembles; it also returns their job manager, which serve drains on its way
// out. It is separate from RunE so a test can drive the served server over a
// transport of its own.
func newServer(serverCtx context.Context, cfg config.Config, pc tools.ContainerRunner, cfgPath string,
	tr *transport.StdioTransport, logger *slog.Logger) (*mcpserver.Server, *job.Manager) {
	srv := mcpserver.New("pcap-analyzer-mcp", Version, tr, logger)
	srv.SetInstructions(tools.Instructions)
	deps := newToolDeps(serverCtx, cfg, pc, cfgPath)
	tools.Register(srv, deps)
	return srv, deps.Jobs
}

func init() {
	rootCmd.AddCommand(serveCmd)
}
