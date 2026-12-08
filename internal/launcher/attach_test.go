package launcher

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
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
	owns     bool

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

func (f *fakeSandbox) Detach(_ context.Context) error {
	f.calls = append(f.calls, "detach")
	return nil
}

func (f *fakeSandbox) OwnsLifecycleOrFalse() bool { return f.owns }

func (f *fakeSandbox) Close() error {
	f.calls = append(f.calls, "close")
	return f.closeErr
}

// isolateAttachDir points the attach anchors at a fresh runtime dir so the
// tests never touch real anchors.
func isolateAttachDir(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
}

// claimOtherTerminal claims the anchor the way a second attached terminal
// would; the caller decides when to release it.
func claimOtherTerminal(t *testing.T) *attachClaim {
	t.Helper()
	other, err := claimAttach("motte-test")
	if err != nil {
		t.Fatal(err)
	}
	return other
}

// recordSignals returns the restoreSignals argument for newAttachSession,
// recording the restore as the first call of the exit sequence.
func recordSignals(fake *fakeSandbox) func() {
	return func() { fake.calls = append(fake.calls, "restore") }
}

// assertShutdownCalls checks the exit sequence: signal handling is restored
// before the sandbox is stopped and closed, exactly once each, with a
// context that was not already canceled.
func assertShutdownCalls(t *testing.T, fake *fakeSandbox) {
	t.Helper()
	if len(fake.calls) != 3 || fake.calls[0] != "restore" || fake.calls[1] != "stop" || fake.calls[2] != "close" {
		t.Errorf("calls = %v, want [restore stop close]", fake.calls)
	}
	if fake.stopCtxErr != nil {
		t.Errorf("stop context already canceled: %v", fake.stopCtxErr)
	}
}

// TestRunAttachedNormalExit: the workload's exit code passes through, signal
// handling is restored, and the sandbox is stopped with a live, bounded
// context and then closed.
func TestRunAttachedNormalExit(t *testing.T) {
	isolateAttachDir(t)
	fake := newFakeSandbox()
	fake.attach = func(context.Context) (int, error) { return 7, nil }

	code, err := newAttachSession(fake, "motte-test", recordSignals(fake)).run(context.Background())
	if code != 7 || err != nil {
		t.Fatalf("session.run = %d, %v; want 7, nil", code, err)
	}
	assertShutdownCalls(t, fake)
	deadline, ok := fake.stopCtx.Deadline()
	if !ok || time.Until(deadline) > shutdownTimeout {
		t.Errorf("stop context deadline = %v (set: %v); want a wait bounded by %v", deadline, ok, shutdownTimeout)
	}
}

// TestRunAttachedSignalShutdown delivers real SIGINT/SIGTERM to the process
// during attach: the attach is canceled, signal handling is restored, and
// the stop/close sequence still runs with a live context.
func TestRunAttachedSignalShutdown(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			isolateAttachDir(t)
			ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stopSignals()

			fake := newFakeSandbox()
			type result struct {
				code int
				err  error
			}
			done := make(chan result, 1)
			go func() {
				code, err := newAttachSession(fake, "motte-test", recordSignals(fake)).run(ctx)
				done <- result{code, err}
			}()

			<-fake.entered
			if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
				t.Fatalf("delivering %v: %v", sig, err)
			}
			select {
			case res := <-done:
				if res.code != 1 || !errors.Is(res.err, context.Canceled) {
					t.Errorf("session.run = %d, %v; want 1, context.Canceled", res.code, res.err)
				}
				assertShutdownCalls(t, fake)
			case <-time.After(5 * time.Second):
				t.Fatal("session.run did not return after the signal")
			}
		})
	}
}

// TestRunAttachedAttachError: an attach failure still stops and closes the
// sandbox and surfaces as an error.
func TestRunAttachedAttachError(t *testing.T) {
	isolateAttachDir(t)
	fake := newFakeSandbox()
	fake.attach = func(context.Context) (int, error) { return -1, errors.New("boom") }

	code, err := newAttachSession(fake, "motte-test", recordSignals(fake)).run(context.Background())
	if code != 1 || err == nil || !strings.Contains(err.Error(), "attaching to motte-test") ||
		!strings.Contains(err.Error(), "boom") {
		t.Fatalf("session.run = %d, %v; want 1, attach error", code, err)
	}
	assertShutdownCalls(t, fake)
}

// TestRunAttachedLogsShutdownFailures: stop and close failures are logged and
// do not change the workload's exit code.
func TestRunAttachedLogsShutdownFailures(t *testing.T) {
	isolateAttachDir(t)
	buf := testutil.SwapLogger(t)
	fake := newFakeSandbox()
	fake.attach = func(context.Context) (int, error) { return 0, nil }
	fake.stop = func(context.Context) error { return errors.New("stop boom") }
	fake.closeErr = errors.New("close boom")

	code, err := newAttachSession(fake, "motte-test", recordSignals(fake)).run(context.Background())
	if code != 0 || err != nil {
		t.Fatalf("session.run = %d, %v; want 0, nil", code, err)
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
	isolateAttachDir(t)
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
	code, err := newAttachSession(fake, "motte-test", recordSignals(fake)).run(ctx)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("shutdown took %v; want a bounded exit", elapsed)
	}
	if code != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("session.run = %d, %v; want 1, context.Canceled", code, err)
	}
	assertShutdownCalls(t, fake)
	if !strings.Contains(buf.String(), "failed to stop sandbox") {
		t.Errorf("stop timeout not logged; log: %s", buf.String())
	}
}

// TestRunAttachedLeavesVMRunningForOtherTerminals: with another live claim,
// a clean exit skips the stop and just releases the handle.
func TestRunAttachedLeavesVMRunningForOtherTerminals(t *testing.T) {
	isolateAttachDir(t)
	other := claimOtherTerminal(t)
	defer other.release()

	fake := newFakeSandbox()
	fake.attach = func(context.Context) (int, error) { return 0, nil }

	code, err := newAttachSession(fake, "motte-test", recordSignals(fake)).run(context.Background())
	if code != 0 || err != nil {
		t.Fatalf("session.run = %d, %v; want 0, nil", code, err)
	}
	if want := []string{"restore", "close"}; !slices.Equal(fake.calls, want) {
		t.Errorf("calls = %v, want %v", fake.calls, want)
	}
}

// TestRunAttachedOwnerDetachesForOtherTerminals: the run owner leaves the
// VM to other terminals by detaching, disarming its fallback cleanup.
func TestRunAttachedOwnerDetachesForOtherTerminals(t *testing.T) {
	isolateAttachDir(t)
	other := claimOtherTerminal(t)
	defer other.release()

	fake := newFakeSandbox()
	fake.attach = func(context.Context) (int, error) { return 0, nil }
	fake.owns = true

	code, err := newAttachSession(fake, "motte-test", recordSignals(fake)).run(context.Background())
	if code != 0 || err != nil {
		t.Fatalf("session.run = %d, %v; want 0, nil", code, err)
	}
	if want := []string{"restore", "detach", "close"}; !slices.Equal(fake.calls, want) {
		t.Errorf("calls = %v, want %v", fake.calls, want)
	}
}

// TestRunAttachedStopsAfterLastTerminalLeaves: the first terminal exits
// without stopping, and the terminal left last still stops the VM.
func TestRunAttachedStopsAfterLastTerminalLeaves(t *testing.T) {
	isolateAttachDir(t)
	other := claimOtherTerminal(t)

	first := newFakeSandbox()
	first.attach = func(context.Context) (int, error) { return 0, nil }
	if _, err := newAttachSession(first, "motte-test", recordSignals(first)).run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"restore", "close"}; !slices.Equal(first.calls, want) {
		t.Errorf("first calls = %v, want %v", first.calls, want)
	}

	other.release()

	second := newFakeSandbox()
	second.attach = func(context.Context) (int, error) { return 0, nil }
	if _, err := newAttachSession(second, "motte-test", recordSignals(second)).run(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertShutdownCalls(t, second)
}

// TestRunAttachedStopsWithoutAttachClaims: when the anchor is unavailable,
// the exit keeps the stop-first behavior and says so.
func TestRunAttachedStopsWithoutAttachClaims(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", blocker)

	buf := testutil.SwapLogger(t)
	fake := newFakeSandbox()
	fake.attach = func(context.Context) (int, error) { return 3, nil }

	code, err := newAttachSession(fake, "motte-test", recordSignals(fake)).run(context.Background())
	if code != 3 || err != nil {
		t.Fatalf("session.run = %d, %v; want 3, nil", code, err)
	}
	assertShutdownCalls(t, fake)
	if !strings.Contains(buf.String(), "attach claims unavailable") {
		t.Errorf("missing claim warning; log: %s", buf.String())
	}
}

// TestAttachSessionExit: a session that ends without attaching — the shape
// of the boot-failure path — runs the same ordered exit sequence.
func TestAttachSessionExit(t *testing.T) {
	isolateAttachDir(t)

	fake := newFakeSandbox()
	session := newAttachSession(fake, "motte-test", recordSignals(fake))
	session.exit(context.Background())

	assertShutdownCalls(t, fake)
}
