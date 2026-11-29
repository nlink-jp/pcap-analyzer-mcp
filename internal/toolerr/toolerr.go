// Package toolerr holds the stable error codes pcap-analyzer-mcp's tools
// return, for a client to branch on. The error itself is nlink-jp/mcptool's
// (ADR-0012): {code, message, details}.
package toolerr

import (
	"context"
	"errors"

	"github.com/nlink-jp/mcptool"
)

const (
	// Argument and workspace validation.
	CodeInvalidArguments   = mcptool.CodeInvalidArguments
	CodeMissingArgument    = mcptool.CodeMissingArgument
	CodeInvalidWorkspaceID = "invalid_workspace_id"
	CodeWorkspaceNotFound  = "workspace_not_found"

	// Host filesystem access.
	CodePathNotAllowed = "path_not_allowed"
	// CodeWorkspaceFailed is the workspace's directory failing: it could not
	// be created, read, written or removed. It came back as invalid_arguments
	// before, as if the caller had erred (ADR-0012).
	CodeWorkspaceFailed = "workspace_failed"

	// Work directory, per organization ADR-021 / ADR-0008. Split out so a
	// caller can tell "you did not pass one" from "it is not there" from
	// "this server refuses to write there".
	CodeWorkDirRequired    = "work_dir_required"
	CodeWorkDirInvalid     = "work_dir_invalid"
	CodeWorkDirNotFound    = "work_dir_not_found"
	CodeWorkDirNotWritable = "work_dir_not_writable"
	CodeWorkDirDenied      = "work_dir_denied"
	CodePcapUnreadable     = "pcap_unreadable"

	// Analysis.
	CodeInvalidDisplayFilter = "invalid_display_filter"
	CodeContainerFailed      = "container_failed"
	CodeTsharkFailed         = "tshark_failed"

	// Async jobs. A job_not_found simply means "re-run the original tool":
	// jobs are in-memory and results are idempotent (ADR-0006).
	CodeJobNotFound = "job_not_found"
	// CodeAnalysisFailed is the fallback for a background job that failed
	// without producing a more specific code.
	CodeAnalysisFailed = "analysis_failed"
	// CodeInternalError reports a bug in this server — a panic recovered at
	// the job boundary or in a call, or a result that could not be encoded.
	// It is never the caller's fault.
	CodeInternalError = mcptool.CodeInternal

	// Payload tools (ADR-0007). A truncated capture has no payload to
	// extract; that is an answer, not a transient failure, and saying so
	// up front is what stops an agent from retrying forever.
	CodePayloadUnavailableTruncatedCapture = "payload_unavailable_truncated_capture"
)

// ContainerFailed maps the error of a container run: container_failed, or a
// cancellation as itself. A cancelled run is not a failed container
// (server-migration §5), and a job's record should say which it was.
func ContainerFailed(err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	return mcptool.Errorf(CodeContainerFailed, "%v", err)
}
