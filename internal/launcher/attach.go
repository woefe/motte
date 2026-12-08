// The attach lifecycle: bridging the terminal to the workload, the
// cross-terminal attach claims that gate the stop, and the stop/close
// sequence that runs on every exit, including signal shutdown.
package launcher

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	msb "github.com/superradcompany/microsandbox/sdk/go"
)

// attachSandbox is the attach and shutdown subset of msb.Sandbox.
type attachSandbox interface {
	AttachDefault(ctx context.Context, opts ...msb.AttachOption) (int, error)
	Stop(ctx context.Context, opts ...msb.StopOption) error
	Detach(ctx context.Context) error
	OwnsLifecycleOrFalse() bool
	Close() error
}

// attachSession is one terminal's attach session: the sandbox handle, the
// anchor claim held for the session's duration, and the restoreSignals func
// the exit sequence runs first. exit runs that sequence on every exit path,
// so the ordering lives in one place.
type attachSession struct {
	name           string
	claim          *attachClaim
	restoreSignals func()
	sandbox        attachSandbox
}

// newAttachSession claims the sandbox's attach anchor. When claims are
// unavailable the session warns and falls back to stop-on-exit.
func newAttachSession(sandbox attachSandbox, name string, restoreSignals func()) *attachSession {
	claim, err := claimAttach(name)
	if err != nil {
		slog.Warn("attach claims unavailable; this exit stops the sandbox", "name", name, "error", err)
	}
	return &attachSession{name: name, claim: claim, restoreSignals: restoreSignals, sandbox: sandbox}
}

// run bridges this terminal to the workload, blocking until the workload
// exits or ctx is canceled, and then ends the session. The named sandbox and
// its root disk persist across runs.
func (s *attachSession) run(ctx context.Context) (int, error) {
	code, attachErr := s.sandbox.AttachDefault(ctx)
	s.exit(ctx)
	if attachErr != nil {
		return 1, fmt.Errorf("attaching to %s: %w", s.name, attachErr)
	}
	return code, nil
}

// exit ends the session: the signal disposition is restored first, so a
// repeated signal kills the process during the shutdown wait instead of
// being swallowed; the last attached terminal stops the sandbox while the
// others release their handle and leave the VM to them; the claim is dropped
// last, so no terminal joins or stops mid-sequence.
func (s *attachSession) exit(ctx context.Context) {
	s.restoreSignals()
	last := s.claim.isLast()
	if !last {
		slog.Info("another terminal is attached; leaving the sandbox running", "name", s.name)
	}
	shutdownSandbox(ctx, s.sandbox, last)
	s.claim.release()
}

// shutdownTimeout bounds the graceful stop wait so a stuck VM cannot hang
// the exit.
var shutdownTimeout = 30 * time.Second

// shutdownSandbox ends this terminal's sandbox session: the last attached
// terminal stops the sandbox; the others release their handle and leave the
// VM running, detaching first when this terminal owns the run so its exit
// does not trigger the runtime's fallback cleanup. Failures are logged. The
// stop and detach run detached from ctx's cancellation, so a signal that
// ended the attach still gets the full sequence.
func shutdownSandbox(ctx context.Context, sandbox attachSandbox, last bool) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if last {
		if err := sandbox.Stop(cleanupCtx); err != nil {
			slog.Error("failed to stop sandbox", "error", err)
		}
	} else if sandbox.OwnsLifecycleOrFalse() {
		if err := sandbox.Detach(cleanupCtx); err != nil {
			slog.Warn("failed to detach; the sandbox may stop on its own", "error", err)
		}
	}
	if err := sandbox.Close(); err != nil {
		slog.Warn("failed to close the sandbox handle", "error", err)
	}
}
