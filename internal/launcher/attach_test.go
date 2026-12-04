package launcher

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	msb "github.com/superradcompany/microsandbox/sdk/go"
	"github.com/woefe/motte/internal/testutil"
)

// fakeSandbox records the attach and shutdown calls. Attach blocks until ctx
// is canceled unless attach overrides it; stop overrides the Stop outcome.
type fakeSandbox struct {
	attach   func(ctx context.Context) (int, error)
	stop     func(ctx context.Context) error
	closeErr error

	entered    chan struct{}
	calls      []string
	stopCtx    context.Context
	stopCtxErr error
}

func newFakeSandbox() *fakeSandbox {
	return &fakeSandbox{entered: make(chan struct{})}
}

func (f *fakeSandbox) AttachDefault(ctx context.Context, _ ...msb.AttachOption) (int, error) {
	close(f.entered)
	if f.attach != nil {
		return f.attach(ctx)
	}
	<-ctx.Done()
	return -1, ctx.Err()
}

func (f *fakeSandbox) Stop(ctx context.Context, _ ...msb.StopOption) error {
	f.calls = append(f.calls, "stop")
	f.stopCtx = ctx
	f.stopCtxErr = ctx.Err()
	if f.stop != nil {
		return f.stop(ctx)
	}
	return nil
}

func (f *fakeSandbox) Close() error {
	f.calls = append(f.calls, "close")
	return f.closeErr
}

// assertShutdownCalls checks that stop ran before close, exactly once each,
// with a context that was not already canceled.
func assertShutdownCalls(t *testing.T, fake *fakeSandbox) {
	t.Helper()
	if len(fake.calls) != 2 || fake.calls[0] != "stop" || fake.calls[1] != "close" {
		t.Errorf("calls = %v, want [stop close]", fake.calls)
	}
	if fake.stopCtxErr != nil {
		t.Errorf("stop context already canceled: %v", fake.stopCtxErr)
	}
}

// TestRunAttachedNormalExit: the workload's exit code passes through and the
// sandbox is stopped with a live, bounded context and then closed.
func TestRunAttachedNormalExit(t *testing.T) {
	fake := newFakeSandbox()
	fake.attach = func(context.Context) (int, error) { return 7, nil }

	code, err := runAttached(context.Background(), fake, "motte-test")
	if code != 7 || err != nil {
		t.Fatalf("runAttached = %d, %v; want 7, nil", code, err)
	}
	assertShutdownCalls(t, fake)
	deadline, ok := fake.stopCtx.Deadline()
	if !ok || time.Until(deadline) > shutdownTimeout {
		t.Errorf("stop context deadline = %v (set: %v); want a wait bounded by %v", deadline, ok, shutdownTimeout)
	}
}

// TestRunAttachedSignalShutdown delivers real SIGINT/SIGTERM to the process
// during attach: the attach is canceled and the stop/close sequence still
// runs with a live context.
func TestRunAttachedSignalShutdown(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stopSignals()

			fake := newFakeSandbox()
			type result struct {
				code int
				err  error
			}
			done := make(chan result, 1)
			go func() {
				code, err := runAttached(ctx, fake, "motte-test")
				done <- result{code, err}
			}()

			<-fake.entered
			if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
				t.Fatalf("delivering %v: %v", sig, err)
			}
			select {
			case res := <-done:
				if res.code != 1 || !errors.Is(res.err, context.Canceled) {
					t.Errorf("runAttached = %d, %v; want 1, context.Canceled", res.code, res.err)
				}
				assertShutdownCalls(t, fake)
			case <-time.After(5 * time.Second):
				t.Fatal("runAttached did not return after the signal")
			}
		})
	}
}

// TestRunAttachedAttachError: an attach failure still stops and closes the
// sandbox and surfaces as an error.
func TestRunAttachedAttachError(t *testing.T) {
	fake := newFakeSandbox()
	fake.attach = func(context.Context) (int, error) { return -1, errors.New("boom") }

	code, err := runAttached(context.Background(), fake, "motte-test")
	if code != 1 || err == nil || !strings.Contains(err.Error(), "attaching to motte-test") ||
		!strings.Contains(err.Error(), "boom") {
		t.Fatalf("runAttached = %d, %v; want 1, attach error", code, err)
	}
	assertShutdownCalls(t, fake)
}

// TestRunAttachedLogsShutdownFailures: stop and close failures are logged and
// do not change the workload's exit code.
func TestRunAttachedLogsShutdownFailures(t *testing.T) {
	buf := testutil.SwapLogger(t)
	fake := newFakeSandbox()
	fake.attach = func(context.Context) (int, error) { return 0, nil }
	fake.stop = func(context.Context) error { return errors.New("stop boom") }
	fake.closeErr = errors.New("close boom")

	code, err := runAttached(context.Background(), fake, "motte-test")
	if code != 0 || err != nil {
		t.Fatalf("runAttached = %d, %v; want 0, nil", code, err)
	}
	assertShutdownCalls(t, fake)
	log := buf.String()
	for _, want := range []string{
		"failed to stop sandbox", "stop boom",
		"failed to close the sandbox handle", "close boom",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log misses %q; log: %s", want, log)
		}
	}
}

// TestRunAttachedBoundsStuckStop: a stop that never completes ends at the
// shutdown timeout instead of hanging the exit, and cleanup runs even though
// the attach context is already canceled.
func TestRunAttachedBoundsStuckStop(t *testing.T) {
	previous := shutdownTimeout
	shutdownTimeout = 50 * time.Millisecond
	t.Cleanup(func() { shutdownTimeout = previous })

	buf := testutil.SwapLogger(t)
	fake := newFakeSandbox()
	fake.stop = func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	code, err := runAttached(ctx, fake, "motte-test")
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("shutdown took %v; want a bounded exit", elapsed)
	}
	if code != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("runAttached = %d, %v; want 1, context.Canceled", code, err)
	}
	assertShutdownCalls(t, fake)
	if !strings.Contains(buf.String(), "failed to stop sandbox") {
		t.Errorf("stop timeout not logged; log: %s", buf.String())
	}
}
