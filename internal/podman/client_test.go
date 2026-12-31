package podman

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRunner records the argv it was handed and replays a canned result.
type fakeRunner struct {
	calls    [][]string
	stdout   string
	stderr   string
	exitCode int
	err      error
	streamed string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	return []byte(f.stdout), []byte(f.stderr), f.exitCode, f.err
}

func (f *fakeRunner) RunStreaming(_ context.Context, stdout, _ io.Writer, name string, args ...string) (int, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	_, _ = io.WriteString(stdout, f.streamed)
	return f.exitCode, f.err
}

func (f *fakeRunner) lastCall() string { return strings.Join(f.calls[len(f.calls)-1], " ") }

func TestVersion(t *testing.T) {
	f := &fakeRunner{stdout: "podman version 6.0.2\n"}
	got, err := NewWithRunner("podman", f).Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != "podman version 6.0.2" {
		t.Errorf("got %q", got)
	}
}

// exec reports a missing binary as exit code -1; that must surface as
// ErrNotInstalled so doctor can tell "podman is absent" from "podman said no".
func TestVersionMissingBinary(t *testing.T) {
	f := &fakeRunner{exitCode: -1, err: exec.ErrNotFound}
	_, err := NewWithRunner("podman", f).Version(context.Background())

	var notInstalled *ErrNotInstalled
	if !errors.As(err, &notInstalled) {
		t.Fatalf("want ErrNotInstalled, got %v", err)
	}
	if !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("ErrNotInstalled must unwrap to the cause")
	}
}

// `podman machine` fails on a host with no machine configured, which is the
// normal case on native Linux. That is a fact, not a failure.
func TestMachineStateAbsentIsNotAnError(t *testing.T) {
	f := &fakeRunner{exitCode: 125, stderr: "Error: no machine"}
	state, err := NewWithRunner("podman", f).MachineState(context.Background())
	if err != nil {
		t.Fatalf("absent machine must not be an error: %v", err)
	}
	if state != "" {
		t.Errorf("state = %q, want empty", state)
	}
}

func TestMachineStateRunning(t *testing.T) {
	f := &fakeRunner{stdout: "running\n"}
	state, err := NewWithRunner("podman", f).MachineState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state != "running" {
		t.Errorf("state = %q", state)
	}
}

// `podman image exists` answers through its exit code and prints nothing.
func TestImageExists(t *testing.T) {
	for _, tt := range []struct {
		code int
		want bool
	}{{0, true}, {1, false}} {
		f := &fakeRunner{exitCode: tt.code}
		got, err := NewWithRunner("podman", f).ImageExists(context.Background(), "img")
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("exit %d: got %v, want %v", tt.code, got, tt.want)
		}
	}
}

func TestImageIDErrorCarriesStderr(t *testing.T) {
	f := &fakeRunner{exitCode: 125, stderr: "no such image\n"}
	_, err := NewWithRunner("podman", f).ImageID(context.Background(), "missing")
	if err == nil {
		t.Fatal("want error")
	}
	if !strings.Contains(err.Error(), "no such image") {
		t.Errorf("error must surface podman's stderr, got: %v", err)
	}
}

// The build context must be a directory holding only the Dockerfile — never
// the working directory, which podman would tar up wholesale.
func TestBuildUsesAnIsolatedContext(t *testing.T) {
	f := &fakeRunner{streamed: "STEP 1/7\n"}
	var out strings.Builder

	if err := NewWithRunner("podman", f).Build(context.Background(), &out, "img:tag", "FROM scratch\n"); err != nil {
		t.Fatal(err)
	}

	call := f.lastCall()
	if !strings.Contains(call, "build --no-cache -t img:tag -f ") {
		t.Errorf("unexpected argv: %s", call)
	}
	if strings.HasSuffix(call, " .") {
		t.Errorf("build context must not be the working directory: %s", call)
	}
	if out.String() != "STEP 1/7\n" {
		t.Errorf("build progress not streamed through: %q", out.String())
	}
}

// A rebuild exists to take Debian security updates. The Dockerfile text never
// changes between rebuilds, so a cached build would reuse the first build's apt
// layer and keep the vulnerable packages (CVE-2026-111497's libbrotli1 was
// still 1.0.9-2+b6 after `build-runtime --force` through v0.6.2).
func TestBuildBypassesLayerCache(t *testing.T) {
	f := &fakeRunner{}
	if err := NewWithRunner("podman", f).Build(context.Background(), io.Discard, "img", "FROM scratch\n"); err != nil {
		t.Fatal(err)
	}
	if call := f.lastCall(); !strings.Contains(call, " --no-cache ") {
		t.Errorf("build must not use the layer cache: %s", call)
	}
}

func TestBuildNonZeroExit(t *testing.T) {
	f := &fakeRunner{exitCode: 1}
	err := NewWithRunner("podman", f).Build(context.Background(), io.Discard, "img", "FROM scratch\n")
	if err == nil {
		t.Fatal("want error on non-zero exit")
	}
}

// The mount probe must itself be harmless: read-only, no network, no
// capabilities. It runs against paths the operator named, but the whole point
// is to find out whether they are reachable at all.
func TestCanMountProbeIsRestricted(t *testing.T) {
	f := &fakeRunner{exitCode: 0}
	ok, _, err := NewWithRunner("podman", f).CanMount(context.Background(), "img", "/some/dir")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("exit 0 means the path is mountable")
	}

	call := f.lastCall()
	for _, want := range []string{"--rm", "--network=none", "--cap-drop=ALL", "/some/dir:/probe:ro"} {
		if !strings.Contains(call, want) {
			t.Errorf("probe missing %q: %s", want, call)
		}
	}
}

func TestCanMountFailureReturnsStderr(t *testing.T) {
	f := &fakeRunner{exitCode: 126, stderr: "statfs /some/dir: no such file or directory\n"}
	ok, reason, err := NewWithRunner("podman", f).CanMount(context.Background(), "img", "/some/dir")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("non-zero exit means not mountable")
	}
	if !strings.Contains(reason, "no such file") {
		t.Errorf("reason should carry podman's stderr, got %q", reason)
	}
}

// Podman writes what a container prints to its log driver as well as to the
// client, and --rm does not remove that copy: with journald, the default,
// packet contents stayed on the machine after the call (measured, see noLog).
// Every kind of run turns the log off, before the image name — after it, the
// flag would be an argument to the container's command.
func TestNoRunLeavesItsOutputInPodmansLog(t *testing.T) {
	ctx := context.Background()
	opts := RunOnceOpts{Image: "img", Cmd: []string{"tshark"}}
	for name, run := range map[string]func(*Client) error{
		"RunOnce": func(c *Client) error { _, err := c.RunOnce(ctx, opts); return err },
		"RunOnceStream": func(c *Client) error {
			_, err := c.RunOnceStream(ctx, opts, func(r io.Reader) error { _, err := io.ReadAll(r); return err })
			return err
		},
		"CanMount": func(c *Client) error { _, _, err := c.CanMount(ctx, "img", "/some/dir"); return err },
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeRunner{}
			if err := run(NewWithRunner("podman", f)); err != nil {
				t.Fatal(err)
			}
			runs := 0
			for _, call := range f.calls {
				if call[1] != "run" {
					continue
				}
				runs++
				flag, image := slices.Index(call, "--log-driver=none"), slices.Index(call, "img")
				if flag < 0 || flag > image {
					t.Errorf("--log-driver=none is not a podman option of this run: %v", call)
				}
			}
			if runs != 1 {
				t.Errorf("%d container runs, want 1: %v", runs, f.calls)
			}
		})
	}
}

// blockingRunner stands in for podman whose `run` lasts until its ctx ends,
// the way exec reports a killed client (exit -1, an error); every other
// command returns at once. It records every argv.
type blockingRunner struct {
	mu    sync.Mutex
	calls [][]string
}

func (b *blockingRunner) record(name string, args []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, append([]string{name}, args...))
}

func (b *blockingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	b.record(name, args)
	if len(args) > 0 && args[0] == "run" {
		<-ctx.Done()
		return nil, nil, -1, errors.New("signal: killed")
	}
	return nil, nil, 0, nil
}

func (b *blockingRunner) RunStreaming(ctx context.Context, stdout, _ io.Writer, name string, args ...string) (int, error) {
	b.record(name, args)
	_, _ = io.WriteString(stdout, "first row\n")
	<-ctx.Done()
	return -1, errors.New("signal: killed")
}

// runName is the --name the run was given; killed reports whether that name
// was then handed to `podman rm -f`.
func (b *blockingRunner) runName(t *testing.T) (name string, killed bool) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.calls {
		for i, a := range c {
			if a == "--name" && i+1 < len(c) {
				name = c[i+1]
			}
		}
	}
	if !strings.HasPrefix(name, "pcap-analyzer-") {
		t.Fatalf("the run carried no container name: %v", b.calls)
	}
	for _, c := range b.calls {
		if len(c) == 4 && c[1] == "rm" && c[2] == "-f" && c[3] == name {
			killed = true
		}
	}
	return name, killed
}

// Killing the podman client leaves the container running (measured, see
// stop), so a run its ctx ends — a time limit or a cancellation — is
// stopped by name, and a cancellation is reported as itself rather than as
// a missing podman.
func TestRunOnceStopsTheContainerItsCtxEnded(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		b := &blockingRunner{}
		_, err := NewWithRunner("podman", b).RunOnce(context.Background(), RunOnceOpts{Image: "img", Timeout: 20 * time.Millisecond})
		var te *ErrTimeout
		if !errors.As(err, &te) {
			t.Errorf("err = %v, want ErrTimeout", err)
		}
		if _, killed := b.runName(t); !killed {
			t.Errorf("the timed-out container was not killed: %v", b.calls)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		b := &blockingRunner{}
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(20 * time.Millisecond); cancel() }()
		_, err := NewWithRunner("podman", b).RunOnce(ctx, RunOnceOpts{Image: "img"})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want the cancellation", err)
		}
		if _, killed := b.runName(t); !killed {
			t.Errorf("the cancelled container was not killed: %v", b.calls)
		}
	})
}

// The same for a streamed run, and for the stop a consumer asks for by
// returning early — a row limit reached.
func TestRunOnceStreamStopsTheContainerItsCtxEnded(t *testing.T) {
	read := func(r io.Reader) error { _, err := r.Read(make([]byte, 16)); return err }
	t.Run("consumer stopped", func(t *testing.T) {
		b := &blockingRunner{}
		res, err := NewWithRunner("podman", b).RunOnceStream(context.Background(), RunOnceOpts{Image: "img"}, read)
		if err != nil || !res.Stopped {
			t.Errorf("res = %+v, err = %v; want a stopped run", res, err)
		}
		if _, killed := b.runName(t); !killed {
			t.Errorf("the container left behind by an early stop was not killed: %v", b.calls)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		b := &blockingRunner{}
		ctx, cancel := context.WithCancel(context.Background())
		consume := func(r io.Reader) error {
			cancel()
			_, err := io.ReadAll(r)
			return err
		}
		_, err := NewWithRunner("podman", b).RunOnceStream(ctx, RunOnceOpts{Image: "img"}, consume)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want the cancellation", err)
		}
		if _, killed := b.runName(t); !killed {
			t.Errorf("the cancelled container was not killed: %v", b.calls)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		b := &blockingRunner{}
		consume := func(r io.Reader) error { _, err := io.ReadAll(r); return err }
		_, err := NewWithRunner("podman", b).RunOnceStream(context.Background(), RunOnceOpts{Image: "img", Timeout: 20 * time.Millisecond}, consume)
		var te *ErrTimeout
		if !errors.As(err, &te) {
			t.Errorf("err = %v, want ErrTimeout", err)
		}
		if _, killed := b.runName(t); !killed {
			t.Errorf("the timed-out container was not killed: %v", b.calls)
		}
	})
}

// Two runs never share a container name.
func TestContainerNamesAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		n := containerName()
		if seen[n] {
			t.Fatalf("%s twice", n)
		}
		seen[n] = true
	}
}
