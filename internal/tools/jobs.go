package tools

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/nlink-jp/mcptool"
	"github.com/nlink-jp/mcptool/job"

	"github.com/nlink-jp/pcap-analyzer-mcp/internal/toolerr"
)

// maxLiveJobs bounds jobs that are queued or running: each is one `podman
// run`, and a client could otherwise submit without limit (ADR-0006).
const maxLiveJobs = 64

// Progress is a coarse view of how far an analysis has advanced.
//
// There is no percentage here on purpose. tshark does not report how far
// through a capture it is, and a fabricated percentage would be worse than
// none: an agent that believes a number will wait on it. The phase and the row
// count are both things actually known.
type Progress struct {
	Phase string `json:"phase"`          // queued | reading | counting | done
	Rows  int    `json:"rows"`           // rows produced so far
	Note  string `json:"note,omitempty"` // free-text detail, when useful
}

// RunFunc performs the work, reporting progress through report.
type RunFunc = job.Work[Progress]

// NewJobs is the analysis job manager: at most concurrency analyses run at
// once and the rest wait in order; at most 64 are queued or running
// (ADR-0006, ADR-0012). A job's panic goes to logger with its stack.
func NewJobs(concurrency int, logger *slog.Logger) *job.Manager[Progress] {
	if concurrency < 1 {
		concurrency = 1
	}
	return job.New[Progress](job.Options{Runners: concurrency, MaxLive: maxLiveJobs, Logger: logger})
}

// submit queues work as tool's job. The work says "reading" once it runs,
// as the job did when it left the queue.
func submit(jobs *job.Manager[Progress], tool string, work RunFunc) (string, error) {
	id, err := jobs.Submit(tool, Progress{Phase: "queued"}, func(ctx context.Context, report func(Progress)) (any, error) {
		report(Progress{Phase: "reading"})
		return work(ctx, report)
	})
	switch {
	case errors.Is(err, job.ErrTooMany):
		return "", mcptool.Errorf(toolerr.CodeAnalysisFailed,
			"too many analyses are already queued or running (limit %d); wait for one to finish", maxLiveJobs)
	case errors.Is(err, job.ErrStopped):
		return "", mcptool.NewError(toolerr.CodeAnalysisFailed, "the server is shutting down and takes no new analysis")
	}
	return id, err
}

// Status is check_job's answer: the shape it had before mcptool/job, with
// a stopped job's state spelled cancelled (ADR-0012).
type Status struct {
	JobID      string         `json:"job_id"`
	Tool       string         `json:"tool"`
	State      string         `json:"state"` // queued | running | done | failed | cancelled
	Progress   Progress       `json:"progress"`
	Result     any            `json:"result,omitempty"`
	Error      *mcptool.Error `json:"error,omitempty"`
	StartedAt  string         `json:"started_at"`
	FinishedAt string         `json:"finished_at,omitempty"`
}

// statusOf turns a job's snapshot into check_job's answer. Times are UTC,
// as they always were here.
func statusOf(s job.Snapshot[Progress]) Status {
	st := Status{
		JobID:     s.ID,
		Tool:      s.Label,
		State:     string(s.State),
		Progress:  s.Progress,
		Result:    s.Result,
		StartedAt: s.QueuedAt.UTC().Format(time.RFC3339),
	}
	if !s.StartedAt.IsZero() {
		st.StartedAt = s.StartedAt.UTC().Format(time.RFC3339)
	}
	if !s.FinishedAt.IsZero() {
		st.FinishedAt = s.FinishedAt.UTC().Format(time.RFC3339)
	}
	switch s.State {
	case job.Done:
		st.Progress.Phase = "done"
		// Progress is only reported every few thousand rows, so a job that
		// finished quickly would otherwise end saying it produced none while
		// its result plainly holds some.
		if n, ok := returnedRows(s.Result); ok {
			st.Progress.Rows = n
		}
	case job.Failed:
		var te *mcptool.Error
		switch {
		case errors.As(s.Err, &te):
			st.Error = te
		case strings.HasPrefix(s.Err.Error(), "panic: "):
			// mcptool recovered it and logged the stack.
			st.Error = mcptool.Errorf(toolerr.CodeInternalError, "the server hit a bug running this job: %s",
				strings.TrimPrefix(s.Err.Error(), "panic: "))
		default:
			st.Error = mcptool.NewError(toolerr.CodeAnalysisFailed, s.Err.Error())
		}
	case job.Cancelled:
		// Said as what it is: the server stopped the job on its way out,
		// which is not an analysis that failed (it was recorded as failed).
		msg := "the job was cancelled: the server shut down while it ran"
		if s.CancelledBeforeStart {
			msg = "server shut down before the job started"
		}
		st.Error = mcptool.NewError(toolerr.CodeAnalysisFailed, msg)
	}
	return st
}

// returnedRows finds the row count in a finished result, so the final
// progress agrees with what came back.
func returnedRows(res any) (int, bool) {
	type returner interface{ RowsReturned() int }
	if r, ok := res.(returner); ok {
		return r.RowsReturned(), true
	}
	if m, ok := res.(map[string]any); ok {
		if n, ok := m["returned"].(int); ok {
			return n, true
		}
	}
	return 0, false
}

// jobNotFound is check_job's answer for an id it does not know.
func jobNotFound(id string) error {
	return mcptool.Errorf(toolerr.CodeJobNotFound,
		"no job %q — jobs are in memory and do not survive a server restart. "+
			"Re-run the original tool: it reads the same read-only capture, so the "+
			"result is the same.", id)
}
