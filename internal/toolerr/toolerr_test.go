package toolerr_test

import (
	"context"
	"errors"
	"testing"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/pcap-analyzer-mcp/internal/toolerr"
)

// The codes are a client-facing contract: renaming one breaks agents that
// branch on it. Pin the wire strings so a rename cannot happen silently.
func TestCodeWireValues(t *testing.T) {
	// A slice, not a map: two constants colliding on the same value must
	// show up as a failure rather than silently deduplicating.
	cases := []struct{ name, got, want string }{
		{"CodeInvalidArguments", toolerr.CodeInvalidArguments, "invalid_arguments"},
		{"CodeMissingArgument", toolerr.CodeMissingArgument, "missing_argument"},
		{"CodeInvalidWorkspaceID", toolerr.CodeInvalidWorkspaceID, "invalid_workspace_id"},
		{"CodeWorkspaceNotFound", toolerr.CodeWorkspaceNotFound, "workspace_not_found"},
		{"CodePathNotAllowed", toolerr.CodePathNotAllowed, "path_not_allowed"},
		{"CodeWorkspaceFailed", toolerr.CodeWorkspaceFailed, "workspace_failed"},
		{"CodePcapUnreadable", toolerr.CodePcapUnreadable, "pcap_unreadable"},
		{"CodeInvalidDisplayFilter", toolerr.CodeInvalidDisplayFilter, "invalid_display_filter"},
		{"CodeContainerFailed", toolerr.CodeContainerFailed, "container_failed"},
		{"CodeTsharkFailed", toolerr.CodeTsharkFailed, "tshark_failed"},
		{"CodeJobNotFound", toolerr.CodeJobNotFound, "job_not_found"},
		{"CodeAnalysisFailed", toolerr.CodeAnalysisFailed, "analysis_failed"},
		{"CodeInternalError", toolerr.CodeInternalError, "internal_error"},
		{"CodePayloadUnavailableTruncatedCapture", toolerr.CodePayloadUnavailableTruncatedCapture, "payload_unavailable_truncated_capture"},
	}
	seen := make(map[string]string, len(cases))
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
		if prev, dup := seen[c.got]; dup {
			t.Errorf("%s and %s share the wire value %q", prev, c.name, c.got)
		}
		seen[c.got] = c.name
	}
}

// A cancelled container run is reported as the cancellation; any other
// failure is container_failed.
func TestContainerFailedKeepsACancellation(t *testing.T) {
	if err := toolerr.ContainerFailed(context.Canceled); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancellation became %v", err)
	}
	var te *mcptool.Error
	if err := toolerr.ContainerFailed(errors.New("podman: no such image")); !errors.As(err, &te) || te.Code != toolerr.CodeContainerFailed {
		t.Errorf("a failure became %v", err)
	}
}
