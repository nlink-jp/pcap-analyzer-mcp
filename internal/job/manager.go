// Package job runs long analyses in the background and tracks them in memory.
//
// Jobs are deliberately not persisted. After a server restart check_job reports
// job_not_found, and the recovery is simply to call the tool again: every
// analysis reads the same read-only capture and is therefore idempotent.
package job

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/nlink-jp/pcap-analyzer-mcp/internal/toolerr"
)

// Job states.
const (
	StateQueued  = "queued"
	StateRunning = "running"
	StateDone    = "done"
	StateFailed  = "failed"
)

// maxFinishedJobs bounds the finished-job history kept in memory.
const maxFinishedJobs = 32

// maxLiveJobs bounds jobs that are queued or running. Eviction only reclaims
// finished ones, so without this a client could submit indefinitely and grow
// the table and its goroutines without limit.
const maxLiveJobs = 64

// ErrTooManyJobs reports that the live-job ceiling was reached.
var ErrTooManyJobs = toolerr.Newf(toolerr.CodeAnalysisFailed,
	"too many analyses are already queued or running (limit %d); wait for one to finish", maxLiveJobs)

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

// Status is the check_job view of a job.
type Status struct {
	JobID      string         `json:"job_id"`
	Tool       string         `json:"tool"`
	State      string         `json:"state"`
	Progress   Progress       `json:"progress"`
	Result     any            `json:"result,omitempty"`
	Error      *toolerr.Error `json:"error,omitempty"`
	StartedAt  string         `json:"started_at"`
	FinishedAt string         `json:"finished_at,omitempty"`
}

// RunFunc performs the work, reporting progress through report.
type RunFunc func(ctx context.Context, report func(Progress)) (any, error)

type jobState struct {
	id   string
	tool string

	mu         sync.Mutex
	state      string
	progress   Progress
	result     any
	err        *toolerr.Error
	startedAt  time.Time
	finishedAt time.Time
}

// Manager owns the in-memory job table and bounds how many analyses run at once.
type Manager struct {
	mu   sync.Mutex
	jobs map[string]*jobState

	// slots caps concurrent runs. Each job is one `podman run`, and letting
	// them multiply without limit would saturate the host — the cost of the
	// ephemeral-container model (ADR-0002).
	slots chan struct{}

	// running counts the jobs whose goroutine has not returned; Wait waits
	// on it.
	running sync.WaitGroup
}

// NewManager creates a job manager allowing maxConcurrent simultaneous runs.
func NewManager(maxConcurrent int) *Manager {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	return &Manager{
		jobs:  make(map[string]*jobState),
		slots: make(chan struct{}, maxConcurrent),
	}
}

// Submit starts run in the background and returns a job id immediately.
//
// ctx must be the server-lifetime context, not the request context: the
// request's context is cancelled the moment the job id is returned, which
// would kill the work before it began (ADR-0006).
func (m *Manager) Submit(ctx context.Context, tool string, run RunFunc) (string, error) {
	id := "job_" + randomHex(8)
	js := &jobState{
		id:        id,
		tool:      tool,
		state:     StateQueued,
		progress:  Progress{Phase: StateQueued},
		startedAt: time.Now(),
	}

	m.mu.Lock()
	if m.liveLocked() >= maxLiveJobs {
		m.mu.Unlock()
		return "", ErrTooManyJobs
	}
	m.jobs[id] = js
	m.evictLocked()
	m.mu.Unlock()

	m.running.Add(1)
	go func() {
		defer m.running.Done()
		// Waiting for a slot happens inside the goroutine so Submit never
		// blocks the caller; the job simply stays "queued" until one frees.
		select {
		case m.slots <- struct{}{}:
		case <-ctx.Done():
			js.finish(nil, errShutdownBeforeStart())
			return
		}
		defer func() { <-m.slots }()

		// A free slot and a cancelled context can be ready in the same
		// instant, and select picks uniformly among ready cases — so winning
		// the slot above is not evidence the server is still running. Without
		// this re-check, shutdown starts roughly half the jobs it should have
		// abandoned, and each one is a fresh podman run (ADR-0002).
		select {
		case <-ctx.Done():
			js.finish(nil, errShutdownBeforeStart())
			return
		default:
		}

		js.begin()
		res, err := runGuarded(ctx, run, js.report)
		js.finish(res, err)
	}()
	return id, nil
}

// Wait waits up to timeout for every job's goroutine to return, and reports
// whether they all did. A server calls it after cancelling the jobs' ctx on
// its way out, so a cancelled run stops its container (podman.Client.stop)
// before the process exits.
func (m *Manager) Wait(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() { m.running.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// errShutdownBeforeStart is the failure recorded for a job that never ran
// because the server was already shutting down when its turn came.
func errShutdownBeforeStart() *toolerr.Error {
	return toolerr.New(toolerr.CodeAnalysisFailed, "server shut down before the job started")
}

// liveLocked counts jobs not yet finished. Caller holds m.mu.
func (m *Manager) liveLocked() int {
	n := 0
	for _, js := range m.jobs {
		js.mu.Lock()
		if js.state == StateQueued || js.state == StateRunning {
			n++
		}
		js.mu.Unlock()
	}
	return n
}

// runGuarded converts a panic into a failed job.
//
// Without this the panic happens on a bare goroutine, where Go terminates the
// process unconditionally — taking the server and every other queued job with
// it, for one bad capture.
func runGuarded(ctx context.Context, run RunFunc, report func(Progress)) (res any, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = toolerr.Newf(toolerr.CodeInternalError,
				"the server hit a bug running this job: %v\n%s", r, debug.Stack())
		}
	}()
	return run(ctx, report)
}

func (js *jobState) begin() {
	js.mu.Lock()
	defer js.mu.Unlock()
	if js.state == StateQueued {
		js.state = StateRunning
		js.progress.Phase = "reading"
		js.startedAt = time.Now()
	}
}

func (js *jobState) report(p Progress) {
	js.mu.Lock()
	defer js.mu.Unlock()
	if js.state == StateRunning {
		js.progress = p
	}
}

func (js *jobState) finish(res any, err error) {
	js.mu.Lock()
	defer js.mu.Unlock()
	if js.state == StateDone || js.state == StateFailed {
		return
	}
	js.finishedAt = time.Now()
	if err != nil {
		js.state = StateFailed
		var te *toolerr.Error
		switch {
		case errors.As(err, &te):
			js.err = te
		case errors.Is(err, context.Canceled):
			// Said as what it is: the server stopped the job on its way
			// out, which is not an analysis that failed.
			js.err = toolerr.New(toolerr.CodeAnalysisFailed, "the job was cancelled: the server shut down while it ran")
		default:
			js.err = toolerr.New(toolerr.CodeAnalysisFailed, err.Error())
		}
		return
	}
	js.state = StateDone
	js.result = res
	js.progress.Phase = "done"
	// Progress is only reported every few thousand rows, so a job that
	// finished quickly would otherwise end saying it produced none while its
	// result plainly holds some.
	if n, ok := returnedRows(res); ok {
		js.progress.Rows = n
	}
}

// Get returns the status of a job, or a job_not_found error carrying the
// recovery instruction.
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

func (m *Manager) Get(jobID string) (Status, error) {
	m.mu.Lock()
	js, ok := m.jobs[jobID]
	m.mu.Unlock()
	if !ok {
		return Status{}, toolerr.Newf(toolerr.CodeJobNotFound,
			"no job %q — jobs are in memory and do not survive a server restart. "+
				"Re-run the original tool: it reads the same read-only capture, so the "+
				"result is the same.", jobID)
	}

	js.mu.Lock()
	defer js.mu.Unlock()
	st := Status{
		JobID:     js.id,
		Tool:      js.tool,
		State:     js.state,
		Progress:  js.progress,
		Result:    js.result,
		Error:     js.err,
		StartedAt: js.startedAt.UTC().Format(time.RFC3339),
	}
	if !js.finishedAt.IsZero() {
		st.FinishedAt = js.finishedAt.UTC().Format(time.RFC3339)
	}
	return st, nil
}

// evictLocked drops the oldest finished jobs beyond maxFinishedJobs.
// Caller holds m.mu.
func (m *Manager) evictLocked() {
	type fin struct {
		id string
		at time.Time
	}
	var finished []fin
	for id, js := range m.jobs {
		js.mu.Lock()
		if js.state == StateDone || js.state == StateFailed {
			finished = append(finished, fin{id, js.finishedAt})
		}
		js.mu.Unlock()
	}
	if len(finished) <= maxFinishedJobs {
		return
	}
	sort.Slice(finished, func(i, j int) bool { return finished[i].at.Before(finished[j].at) })
	for _, f := range finished[:len(finished)-maxFinishedJobs] {
		delete(m.jobs, f.id)
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing is unrecoverable in practice; a time-based
		// fallback keeps ids unique enough for an in-memory table.
		return hex.EncodeToString([]byte(time.Now().Format("150405.000000000")))[:2*n]
	}
	return hex.EncodeToString(b)
}
