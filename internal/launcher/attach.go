// The attach lifecycle: bridging the terminal to the workload and the
// stop/close sequence that runs on every exit, including signal shutdown.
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
	Close() error
}

// runAttached bridges this terminal to the workload, blocking until the
// workload exits or ctx is canceled. The sandbox is stopped and closed on
// every exit path; the named sandbox and its root disk persist across runs.
func runAttached(ctx context.Context, sandbox attachSandbox, name string) (int, error) {
	code, attachErr := sandbox.AttachDefault(ctx)
	shutdownSandbox(ctx, sandbox)
	if attachErr != nil {
		return 1, fmt.Errorf("attaching to %s: %w", name, attachErr)
	}
	return code, nil
}

// shutdownTimeout bounds the graceful stop wait so a stuck VM cannot hang
// the exit.
var shutdownTimeout = 30 * time.Second

// shutdownSandbox stops and closes the sandbox, logging failures. The stop
// runs detached from ctx's cancellation, so a signal that ended the attach
// still gets the full stop/close sequence.
func shutdownSandbox(ctx context.Context, sandbox attachSandbox) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := sandbox.Stop(cleanupCtx); err != nil {
		slog.Error("failed to stop sandbox", "error", err)
	}
	if err := sandbox.Close(); err != nil {
		slog.Warn("failed to close the sandbox handle", "error", err)
	}
}
