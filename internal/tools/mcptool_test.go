package tools

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcptool"
	"github.com/nlink-jp/mcptool/job"
	"github.com/nlink-jp/mcptool/tooltest"

	"github.com/nlink-jp/pcap-analyzer-mcp/internal/toolerr"
)

// pathTools are the tools that name work_dir: every one requires it.
var pathTools = []string{
	"create_workspace", "describe_workspace", "list_workspaces", "delete_workspace",
	"protocol_hierarchy", "list_conversations", "query_packets", "follow_stream", "extract_objects",
}

// The three probe clients open in the era a dual-era server should, and the
// schemas hold ADR-021 §10's contract (migration policy §5).
func TestProbesAndSchemaContract(t *testing.T) {
	d := newDeps(&fakeRunner{})
	tooltest.ProbeMatrix(t, server(d))
	tooltest.SchemaContract(t, server(d)(t), tooltest.Contract{PathTools: pathTools})
}

// Every tool refuses a name it does not declare, and one in another case —
// get_usage and describe_runtime included, which read no argument and took
// any (ADR-0012).
func TestEveryToolRefusesAnUnknownName(t *testing.T) {
	d := newDeps(&fakeRunner{})
	cl := tooltest.Open(t, server(d))
	list, err := cl.ListTools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Tools) != 12 {
		t.Fatalf("%d tools", len(list.Tools))
	}
	for _, tool := range list.Tools {
		for _, c := range []struct{ args, name string }{
			{`{"no_such_argument":1}`, "no_such_argument"},
			{`{"Work_dir":"/tmp"}`, "Work_dir"},
		} {
			te, ok := tooltest.ToolError(tooltest.Call(t, cl, tool.Name, c.args))
			if !ok || te.Code != "invalid_arguments" || te.Details["argument"] != c.name {
				t.Errorf("%s %s: %+v", tool.Name, c.args, te)
			}
		}
	}
}

// Argument errors, whole: a required one left out is missing_argument, an
// empty one or one out of range is invalid_arguments, each naming the
// argument (ADR-0012 §3).
func TestArgumentErrorsWhole(t *testing.T) {
	d := newDeps(&fakeRunner{})
	cl := tooltest.Open(t, server(d))
	q, _ := json.Marshal(t.TempDir())
	wd := string(q)
	for _, c := range []struct{ tool, args, want string }{
		{"create_workspace", `{"work_dir":` + wd + `}`,
			`{"code":"missing_argument","message":"missing required argument \"pcap_path\"","details":{"argument":"pcap_path"}}`},
		{"create_workspace", `{"pcap_path":"","work_dir":` + wd + `}`,
			`{"code":"invalid_arguments","message":"pcap_path is required","details":{"argument":"pcap_path"}}`},
		{"describe_workspace", `{"workspace_id":"","work_dir":` + wd + `}`,
			`{"code":"invalid_arguments","message":"workspace_id is required","details":{"argument":"workspace_id"}}`},
		{"follow_stream", `{"workspace_id":"w","work_dir":` + wd + `,"stream":-1}`,
			`{"code":"invalid_arguments","message":"stream must not be negative","details":{"argument":"stream"}}`},
		{"follow_stream", `{"workspace_id":"w","work_dir":` + wd + `,"stream":0,"length":-1}`,
			`{"code":"invalid_arguments","message":"offset and length must not be negative","details":{"argument":"length"}}`},
		{"extract_objects", `{"workspace_id":"w","work_dir":` + wd + `,"protocol":""}`,
			`{"code":"invalid_arguments","message":"protocol is required","details":{"argument":"protocol"}}`},
		{"list_conversations", `{"workspace_id":"w","work_dir":` + wd + `,"transport":"sctp"}`,
			`{"code":"invalid_arguments","message":"transport must be tcp or udp, got \"sctp\"","details":{"argument":"transport"}}`},
		{"query_packets", `{"workspace_id":"w","work_dir":` + wd + `,"limit":-1}`,
			`{"code":"invalid_arguments","message":"limit must not be negative; use 0 for an unlimited export","details":{"argument":"limit"}}`},
		{"check_job", `{"job_id":" "}`,
			`{"code":"invalid_arguments","message":"job_id is required","details":{"argument":"job_id"}}`},
		{"query_packets", `{"workspace_id":"w","work_dir":` + wd + `,"limit":"ten"}`, ``},
	} {
		r := tooltest.Call(t, cl, c.tool, c.args)
		var b struct{ Text string }
		_ = json.Unmarshal(r.Content[0], &b)
		if c.want == "" { // a wrong type: mcptool's wording, names the argument
			te, ok := tooltest.ToolError(r)
			if !ok || te.Code != "invalid_arguments" || te.Details["argument"] != "limit" {
				t.Errorf("%s %s: %s", c.tool, c.args, b.Text)
			}
			continue
		}
		if !r.IsError || b.Text != c.want {
			t.Errorf("%s %s:\n got %s\nwant %s", c.tool, c.args, b.Text, c.want)
		}
	}
}

// check_job's answer, state by state (migration policy §2.5): a stopped job
// is cancelled — it was recorded as failed — with the message it had; a
// panic is internal_error without the stack, which went to the client before.
// The times are given in another zone and answered in UTC.
func TestCheckJobAnswersEachState(t *testing.T) {
	at := time.Date(2026, 11, 29, 19, 0, 0, 0, time.FixedZone("JST", 9*3600))
	base := job.Snapshot[Progress]{ID: "job_1", Label: "query_packets", QueuedAt: at, StartedAt: at.Add(time.Second)}
	with := func(f func(*job.Snapshot[Progress])) job.Snapshot[Progress] { s := base; f(&s); return s }
	for _, c := range []struct {
		name string
		snap job.Snapshot[Progress]
		want string
	}{
		{"queued", with(func(s *job.Snapshot[Progress]) {
			s.State = job.Queued
			s.StartedAt = time.Time{}
			s.Progress = Progress{Phase: "queued"}
		}),
			`{"job_id":"job_1","tool":"query_packets","state":"queued","progress":{"phase":"queued","rows":0},"started_at":"2026-11-29T10:00:00Z"}`},
		{"running", with(func(s *job.Snapshot[Progress]) {
			s.State = job.Running
			s.Progress = Progress{Phase: "reading", Rows: 10000}
		}),
			`{"job_id":"job_1","tool":"query_packets","state":"running","progress":{"phase":"reading","rows":10000},"started_at":"2026-11-29T10:00:01Z"}`},
		{"done", with(func(s *job.Snapshot[Progress]) {
			s.State = job.Done
			s.FinishedAt = at.Add(2 * time.Second)
			s.Result = map[string]any{"returned": 3}
		}),
			`{"job_id":"job_1","tool":"query_packets","state":"done","progress":{"phase":"done","rows":3},"result":{"returned":3},"started_at":"2026-11-29T10:00:01Z","finished_at":"2026-11-29T10:00:02Z"}`},
		{"failed with a code", with(func(s *job.Snapshot[Progress]) {
			s.State = job.Failed
			s.FinishedAt = at.Add(2 * time.Second)
			s.Err = mcptool.NewError(toolerr.CodeContainerFailed, "podman: no such image")
		}),
			`{"job_id":"job_1","tool":"query_packets","state":"failed","progress":{"phase":"","rows":0},"error":{"code":"container_failed","message":"podman: no such image"},"started_at":"2026-11-29T10:00:01Z","finished_at":"2026-11-29T10:00:02Z"}`},
		{"failed with no code", with(func(s *job.Snapshot[Progress]) {
			s.State = job.Failed
			s.FinishedAt = at.Add(2 * time.Second)
			s.Err = errors.New("short read")
		}),
			`{"job_id":"job_1","tool":"query_packets","state":"failed","progress":{"phase":"","rows":0},"error":{"code":"analysis_failed","message":"short read"},"started_at":"2026-11-29T10:00:01Z","finished_at":"2026-11-29T10:00:02Z"}`},
		{"panicked", with(func(s *job.Snapshot[Progress]) {
			s.State = job.Failed
			s.FinishedAt = at.Add(2 * time.Second)
			s.Err = errors.New("panic: index out of range")
		}),
			`{"job_id":"job_1","tool":"query_packets","state":"failed","progress":{"phase":"","rows":0},"error":{"code":"internal_error","message":"the server hit a bug running this job: index out of range"},"started_at":"2026-11-29T10:00:01Z","finished_at":"2026-11-29T10:00:02Z"}`},
		{"cancelled", with(func(s *job.Snapshot[Progress]) {
			s.State = job.Cancelled
			s.FinishedAt = at.Add(2 * time.Second)
			s.Progress = Progress{Phase: "reading"}
		}),
			`{"job_id":"job_1","tool":"query_packets","state":"cancelled","progress":{"phase":"reading","rows":0},"error":{"code":"analysis_failed","message":"the job was cancelled: the server shut down while it ran"},"started_at":"2026-11-29T10:00:01Z","finished_at":"2026-11-29T10:00:02Z"}`},
		{"cancelled before it started", with(func(s *job.Snapshot[Progress]) {
			s.State = job.Cancelled
			s.CancelledBeforeStart = true
			s.StartedAt = time.Time{}
			s.FinishedAt = at.Add(2 * time.Second)
			s.Progress = Progress{Phase: "queued"}
		}),
			`{"job_id":"job_1","tool":"query_packets","state":"cancelled","progress":{"phase":"queued","rows":0},"error":{"code":"analysis_failed","message":"server shut down before the job started"},"started_at":"2026-11-29T10:00:00Z","finished_at":"2026-11-29T10:00:02Z"}`},
	} {
		got, err := json.Marshal(statusOf(c.snap))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

// A job the manager will not take is answered as the old manager answered
// it: analysis_failed, saying why.
func TestARefusedJobSaysWhy(t *testing.T) {
	jobs := NewJobs(1, nil)
	block := make(chan struct{})
	defer close(block)
	for i := 0; i < maxLiveJobs; i++ {
		if _, err := submit(jobs, "query_packets", func(ctx context.Context, _ func(Progress)) (any, error) {
			select {
			case <-block:
			case <-ctx.Done():
			}
			return nil, ctx.Err()
		}); err != nil {
			t.Fatalf("job %d: %v", i, err)
		}
	}
	_, err := submit(jobs, "query_packets", func(context.Context, func(Progress)) (any, error) { return nil, nil })
	var te *mcptool.Error
	if !errors.As(err, &te) || te.Code != "analysis_failed" || !strings.Contains(te.Message, "limit 64") {
		t.Errorf("the 65th job: %v", err)
	}
	jobs.Stop()
	_, err = submit(jobs, "query_packets", func(context.Context, func(Progress)) (any, error) { return nil, nil })
	if !errors.As(err, &te) || te.Code != "analysis_failed" || !strings.Contains(te.Message, "shutting down") {
		t.Errorf("after the stop: %v", err)
	}
	if !jobs.Wait(5 * time.Second) {
		t.Error("the stopped jobs did not unwind")
	}
}

// A job's work starts by saying "reading", as the job did when it left the
// queue, and a stopped job's work ends cancelled.
func TestAStoppedJobIsCancelled(t *testing.T) {
	jobs := NewJobs(1, nil)
	running := make(chan struct{})
	id, err := submit(jobs, "query_packets", func(ctx context.Context, _ func(Progress)) (any, error) {
		close(running)
		<-ctx.Done()
		return nil, toolerr.ContainerFailed(ctx.Err())
	})
	if err != nil {
		t.Fatal(err)
	}
	<-running
	if s, _ := jobs.Get(id); s.Progress.Phase != "reading" {
		t.Errorf("phase %q, want reading", s.Progress.Phase)
	}
	jobs.Stop()
	if !jobs.Wait(5 * time.Second) {
		t.Fatal("the stopped job did not unwind")
	}
	if s, _ := jobs.Get(id); s.State != job.Cancelled {
		t.Errorf("state %s, want cancelled", s.State)
	}
}

// get_usage answers plain text with every section of usageDoc, and its
// recovery table names every code toolerr declares (read from the source)
// and mcptool's own.
func TestGetUsageIsPlainTextNamingEveryCode(t *testing.T) {
	d := newDeps(&fakeRunner{})
	r := tooltest.Call(t, tooltest.Open(t, server(d)), "get_usage", `{}`)
	var b struct{ Type, Text string }
	_ = json.Unmarshal(r.Content[0], &b)
	if r.IsError || b.Type != "text" || strings.HasPrefix(strings.TrimSpace(b.Text), "{") {
		t.Fatalf("get_usage is not plain text: %.80s", b.Text)
	}
	doc := usageDoc(65536, 10000)
	if len(usageSections) != len(doc) {
		t.Errorf("usageSections has %d sections, usageDoc %d", len(usageSections), len(doc))
	}
	for _, s := range usageSections {
		if _, ok := doc[s.key]; !ok {
			t.Errorf("usageSections names %q, which usageDoc lacks", s.key)
		}
		if !strings.Contains(b.Text, "## "+s.title) {
			t.Errorf("the text lacks the %q heading", s.title)
		}
	}
	errs := doc["errors"].(map[string]any)
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "toolerr", "toolerr.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]bool{"internal_error": true, "invalid_arguments": true, "missing_argument": true}
	for _, decl := range file.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, spec := range g.Specs {
			vs := spec.(*ast.ValueSpec)
			for i := range vs.Names {
				if i < len(vs.Values) {
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						v, _ := strconv.Unquote(lit.Value)
						codes[v] = true
					}
				}
			}
		}
	}
	if len(codes) < 15 {
		t.Fatalf("read %d codes from toolerr.go; the test is watching nothing", len(codes))
	}
	for code := range codes {
		if _, ok := errs[code]; !ok {
			t.Errorf("the recovery table has no row for %s", code)
		}
		if !strings.Contains(b.Text, "- "+code+": ") {
			t.Errorf("the text has no row for %s", code)
		}
	}
}

// A work directory this server cannot read is workspace_failed, not the
// caller's invalid_arguments (ADR-0012).
func TestAnUnreadableWorkDirIsWorkspaceFailed(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads any directory")
	}
	d := newDeps(&fakeRunner{})
	dir := filepath.Join(t.TempDir(), "locked")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Workspace.List(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o300); err != nil { // writable, not readable
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	_, err := d.Workspace.List(dir)
	var te *mcptool.Error
	if !errors.As(err, &te) || te.Code != toolerr.CodeWorkspaceFailed {
		t.Errorf("List of an unreadable work_dir: %v", err)
	}
}

// A workspace whose meta.json is there but unreadable is workspace_failed;
// one with no meta.json is still workspace_not_found (ADR-0012).
func TestAnUnreadableWorkspaceIsWorkspaceFailed(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads any file")
	}
	d := newDeps(&fakeRunner{})
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"locked", "empty", "metadir"} {
		if err := os.Mkdir(filepath.Join(root, id), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	meta := filepath.Join(root, "locked", "meta.json")
	if err := os.WriteFile(meta, []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	// The caller named a plain file, or a directory whose meta.json is a
	// directory: the wrong id, which no retry mends.
	if err := os.WriteFile(filepath.Join(root, "notes"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "metadir", "meta.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{
		"locked": "workspace_failed", "empty": "workspace_not_found",
		"notes": "workspace_not_found", "metadir": "workspace_not_found",
	} {
		_, err := call(t, d, "describe_workspace", map[string]any{"workspace_id": id, "work_dir": root})
		var te *mcptool.Error
		if !errors.As(err, &te) || te.Code != want {
			t.Errorf("%s: %v, want %s", id, err, want)
		}
	}
}

// A real panic in a job's work is answered internal_error: statusOf reads
// mcptool/job's own wording, so this runs the manager rather than building
// the error by hand.
func TestAJobPanicIsAnsweredAsInternalError(t *testing.T) {
	jobs := NewJobs(1, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer func() { jobs.Stop(); jobs.Wait(5 * time.Second) }()
	id, err := submit(jobs, "query_packets", func(context.Context, func(Progress)) (any, error) {
		var m map[string]int
		m["x"] = 1
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st := waitFinished(t, jobs, id)
	if st.State != "failed" || st.Error == nil || st.Error.Code != "internal_error" ||
		!strings.HasPrefix(st.Error.Message, "the server hit a bug running this job: ") {
		t.Errorf("status = %+v, error %+v", st, st.Error)
	}
}

// [jobs] max_concurrent jobs run at once and the rest wait queued.
func TestAtMostMaxConcurrentJobsRun(t *testing.T) {
	jobs := NewJobs(2, nil)
	release := make(chan struct{})
	defer func() { close(release); jobs.Stop(); jobs.Wait(5 * time.Second) }()
	var ids []string
	for i := 0; i < 3; i++ {
		id, err := submit(jobs, "query_packets", func(ctx context.Context, _ func(Progress)) (any, error) {
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		running, queued := 0, 0
		for _, id := range ids {
			s, _ := jobs.Get(id)
			switch s.State {
			case job.Running:
				running++
			case job.Queued:
				queued++
			}
		}
		if running == 2 && queued == 1 {
			// Not a moment on the way to three running: still so a little later.
			time.Sleep(50 * time.Millisecond)
			r, q := 0, 0
			for _, id := range ids {
				s, _ := jobs.Get(id)
				switch s.State {
				case job.Running:
					r++
				case job.Queued:
					q++
				}
			}
			if r != 2 || q != 1 {
				t.Fatalf("%d running, %d queued after settling; want 2 and 1", r, q)
			}
			return
		}
		if running > 2 || time.Now().After(deadline) {
			t.Fatalf("%d running, %d queued; want 2 and 1", running, queued)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The 32 most recent finished jobs are kept; an older one is job_not_found.
func TestThirtyTwoFinishedJobsAreKept(t *testing.T) {
	jobs := NewJobs(4, nil)
	var ids []string
	for i := 0; i < 40; i++ {
		id, err := submit(jobs, "query_packets", func(context.Context, func(Progress)) (any, error) { return nil, nil })
		if err != nil {
			t.Fatal(err)
		}
		waitFinished(t, jobs, id)
		ids = append(ids, id)
	}
	if _, ok := jobs.Get(ids[0]); ok {
		t.Error("the oldest of 40 finished jobs is still kept")
	}
	for _, id := range ids[40-32:] {
		if _, ok := jobs.Get(id); !ok {
			t.Errorf("%s, among the 32 most recent, is gone", id)
		}
	}
}

// waitFinished polls a job until it has finished and answers it.
func waitFinished(t *testing.T, jobs *job.Manager[Progress], id string) Status {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s, ok := jobs.Get(id); ok && !s.FinishedAt.IsZero() {
			return statusOf(s)
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("job %s did not finish", id)
	return Status{}
}
