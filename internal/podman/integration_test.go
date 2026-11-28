//go:build integration

package podman

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/pcap-analyzer-mcp/internal/config"
)

// These drive real podman. The image only has to have sh and sleep: the
// analysis image by default, or any other through PCAP_ANALYZER_TEST_IMAGE
// (an alpine image does).
//
//	go test -tags integration ./internal/podman/

// recordingRunner is the real runner, remembering the names it ran.
type recordingRunner struct {
	execRunner
	names chan string
}

func (r recordingRunner) note(args []string) {
	for i, a := range args {
		if a == "--name" && i+1 < len(args) {
			r.names <- args[i+1]
		}
	}
}

func (r recordingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	r.note(args)
	return r.execRunner.Run(ctx, name, args...)
}

func (r recordingRunner) RunStreaming(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (int, error) {
	r.note(args)
	return r.execRunner.RunStreaming(ctx, stdout, stderr, name, args...)
}

func testImage(t *testing.T) string {
	t.Helper()
	pc := New()
	if _, err := pc.Version(context.Background()); err != nil {
		t.Skipf("podman unavailable: %v", err)
	}
	img := os.Getenv("PCAP_ANALYZER_TEST_IMAGE")
	if img == "" {
		img = config.Default().Container.Image
	}
	if ok, err := pc.ImageExists(context.Background(), img); err != nil || !ok {
		t.Skipf("%s is not present; build it or set PCAP_ANALYZER_TEST_IMAGE", img)
	}
	return img
}

// gone waits up to 10 s for the named container to disappear.
func gone(t *testing.T, name string) bool {
	t.Helper()
	for i := 0; i < 50; i++ {
		out, _ := exec.Command("podman", "ps", "-a", "--filter", "name=^"+name+"$", "--format", "{{.Names}}").Output()
		if strings.TrimSpace(string(out)) == "" {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

// A run its time limit, a cancellation or an early stop ends leaves no
// container behind. Without stop each of these containers would still be
// sleeping when the test looks.
func TestARunEndedEarlyLeavesNoContainer(t *testing.T) {
	img := testImage(t)
	opts := RunOnceOpts{Image: img, Network: "none", Cmd: []string{"sh", "-c", "echo started; sleep 60"}}
	cases := []struct {
		name string
		run  func(*Client) error
	}{
		{"time limit", func(c *Client) error {
			o := opts
			o.Timeout = 3 * time.Second
			_, err := c.RunOnce(context.Background(), o)
			var te *ErrTimeout
			if !errors.As(err, &te) {
				return errors.New("want ErrTimeout, got " + errString(err))
			}
			return nil
		}},
		{"cancellation", func(c *Client) error {
			ctx, cancel := context.WithCancel(context.Background())
			go func() { time.Sleep(3 * time.Second); cancel() }()
			if _, err := c.RunOnce(ctx, opts); !errors.Is(err, context.Canceled) {
				return errors.New("want the cancellation, got " + errString(err))
			}
			return nil
		}},
		{"cancellation before the container runs", func(c *Client) error {
			// About 100 ms in, the client has made a container that is only
			// "Initialized", which `podman kill` refuses (measured).
			ctx, cancel := context.WithCancel(context.Background())
			go func() { time.Sleep(100 * time.Millisecond); cancel() }()
			if _, err := c.RunOnce(ctx, opts); !errors.Is(err, context.Canceled) {
				return errors.New("want the cancellation, got " + errString(err))
			}
			return nil
		}},
		{"early stop", func(c *Client) error {
			res, err := c.RunOnceStream(context.Background(), opts, func(r io.Reader) error {
				_, err := r.Read(make([]byte, 8))
				return err
			})
			if err != nil || !res.Stopped {
				return errors.New("want a stopped run, got " + errString(err))
			}
			return nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := recordingRunner{names: make(chan string, 4)}
			c := NewWithRunner("podman", rr)
			if err := tc.run(c); err != nil {
				t.Fatal(err)
			}
			name := <-rr.names
			if !gone(t, name) {
				_ = exec.Command("podman", "rm", "-f", name).Run()
				t.Fatalf("container %s was still there 10 s after the run ended", name)
			}
		})
	}
}

func errString(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}
