package tools

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/pcap-analyzer-mcp/internal/toolerr"
)

// asyncField is the shared schema fragment for the async option. Only the
// tools that read the whole capture offer it (ADR-0006).
const asyncField = `"async": {"type": "boolean", "description": "Run in the background and return a job_id immediately. Use for large captures: a full pass takes minutes and would otherwise hit your request timeout. Poll with check_job."}`

// dispatch runs work synchronously, or hands it to the job manager when the
// caller asked for async.
//
// Everything that can be checked up front — arguments, the workspace, the
// output directory — has already been checked by the time this is reached, so
// an async call still fails immediately on a mistake instead of returning a
// job id that is doomed (ADR-0006).
func (d *Deps) dispatch(ctx context.Context, async bool, tool string, work RunFunc) (any, error) {
	if !async {
		return work(ctx, func(Progress) {})
	}
	// The job outlives this request, so it runs under the job manager's own
	// context, not the request's — that is cancelled the moment the job id is
	// returned; serve.Run stops the manager on the way out.
	id, err := submit(d.Jobs, tool, work)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"job_id":    id,
		"state":     "queued",
		"tool":      tool,
		"poll_with": "check_job",
		"note": "Running in the background. Call check_job with this job_id; " +
			"the finished result is identical to the synchronous one.",
	}, nil
}

// --- check_job --------------------------------------------------------------

type checkJobArgs struct {
	JobID string `json:"job_id"`
}

func (d *Deps) checkJob() registration {
	return registration{
		desc: mcptool.Tool{
			Name: "check_job",
			Description: "Progress and result of a background analysis started with async. " +
				"While it runs you get a phase and the row count so far; when it finishes " +
				"you get exactly the result the synchronous call would have returned. " +
				"job_not_found means the server restarted — just re-run the original tool.",
			InputSchema: json.RawMessage(`{
  "type": "object",
  "properties": {
    "job_id": {"type": "string", "description": "From the tool call that started the job."}
  },
  "required": ["job_id"],
  "additionalProperties": false
}`),
		},
		add: typed(func(_ context.Context, a checkJobArgs) (any, error) {
			if strings.TrimSpace(a.JobID) == "" {
				return nil, mcptool.NewError(toolerr.CodeInvalidArguments, "job_id is required").With("argument", "job_id")
			}
			snap, ok := d.Jobs.Get(a.JobID)
			if !ok {
				return nil, jobNotFound(a.JobID)
			}
			return statusOf(snap), nil
		}),
	}
}
