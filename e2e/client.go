//go:build e2e

// Package e2e drives the built binary as a real MCP client would: over stdio,
// opened with nlink-jp/mcp's client (organization ADR-030 §6), against real
// podman and the real analysis image.
//
// The unit tests exercise the pieces against recorded output. This exercises
// the thing an agent actually talks to, which is where the defects that
// mattered have turned up.
package e2e

import (
	"context"
	"encoding/json"
	"os/exec"
	"testing"
	"time"

	"github.com/nlink-jp/mcp"
	"github.com/nlink-jp/mcp/client"
)

// Client is the module's MCP client over a subprocess's stdio.
type Client struct {
	cmd *exec.Cmd
	cl  *client.Client
	t   *testing.T
}

// Start launches the server binary and opens it, as a dual-era client does:
// nothing here writes the handshake by hand.
func Start(t *testing.T, binary string, args ...string) *Client {
	t.Helper()

	cmd := exec.Command(binary, append([]string{"serve"}, args...)...)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	// Diagnostics go to stderr; keeping them off the protocol channel is the
	// property being relied on here.
	cmd.Stderr = nil

	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", binary, err)
	}
	conn, err := client.NewLineConn(out, in, func() { _ = cmd.Process.Kill() }, client.LineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cl, err := client.Open(ctx, conn, client.Options{Client: mcp.Implementation{Name: "e2e", Version: "1"}})
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("open: %v", err)
	}
	c := &Client{cmd: cmd, cl: cl, t: t}
	t.Cleanup(c.Close)
	return c
}

// Close shuts the server down.
func (c *Client) Close() {
	_ = c.cl.Close()
	done := make(chan struct{})
	go func() { _ = c.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = c.cmd.Process.Kill()
	}
}

// ToolNames returns the registered tool names.
func (c *Client) ToolNames() []string {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	list, err := c.cl.ListTools(ctx)
	if err != nil {
		c.t.Fatalf("tools/list: %v", err)
	}
	names := make([]string, 0, len(list.Tools))
	for _, t := range list.Tools {
		names = append(names, t.Name)
	}
	return names
}

// Call invokes a tool and decodes the JSON payload of its single text block.
// isError reports the MCP-level isError flag; a tool error is not a test
// failure, since several scenarios assert on one.
func (c *Client) Call(tool string, args map[string]any) (payload map[string]any, isError bool) {
	c.t.Helper()
	text, isError := c.CallText(tool, args)
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		c.t.Fatalf("%s: payload is not a JSON object: %v\n%s", tool, err, text)
	}
	return payload, isError
}

// CallText invokes a tool and returns the text of its single text block —
// get_usage answers plain text (ADR-0012).
func (c *Client) CallText(tool string, args map[string]any) (text string, isError bool) {
	c.t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	res, err := c.cl.CallTool(ctx, tool, args, nil)
	if err != nil {
		c.t.Fatalf("%s: %v", tool, err)
	}
	var block struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if len(res.Content) != 1 || json.Unmarshal(res.Content[0], &block) != nil || block.Type != "text" {
		c.t.Fatalf("%s: expected one text block, got %s", tool, res.Content)
	}
	return block.Text, res.IsError
}

// MustCall fails the test if the tool returned an error.
func (c *Client) MustCall(tool string, args map[string]any) map[string]any {
	c.t.Helper()
	p, isErr := c.Call(tool, args)
	if isErr {
		c.t.Fatalf("%s failed: %v", tool, p)
	}
	return p
}

// PollJob polls check_job until the job settles.
func (c *Client) PollJob(jobID string, timeout time.Duration) map[string]any {
	c.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st := c.MustCall("check_job", map[string]any{"job_id": jobID})
		switch st["state"] {
		case "done", "failed", "cancelled":
			return st
		}
		time.Sleep(50 * time.Millisecond)
	}
	c.t.Fatalf("job %s did not finish within %s", jobID, timeout)
	return nil
}
