//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package launcher

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// attachClaim is one terminal's hold on a sandbox's attach anchor: a shared
// flock for the duration of the attach session, or an exclusive one grabbed
// by an exit probe. The kernel releases a crashed terminal's flock, so a
// stale claim never keeps the VM from stopping.
type attachClaim struct{ f *os.File }

// claimAttach joins the anchor for name with a shared claim, waiting while
// another terminal finishes a last-exit stop.
func claimAttach(name string) (*attachClaim, error) {
	f, err := os.OpenFile(attachAnchorPath(name), os.O_RDWR|os.O_CREATE, 0o666)
	if err != nil {
		return nil, fmt.Errorf("opening the attach anchor: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("claiming the attach anchor: %w", err)
	}
	return &attachClaim{f: f}, nil
}

// isLast upgrades the claim to an exclusive hold, which succeeds only while
// no other terminal claims the sandbox. The hold is kept until release, so
// no terminal claims the sandbox while this one stops it.
func (c *attachClaim) isLast() bool {
	if c == nil {
		return true
	}
	return syscall.Flock(int(c.f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
}

// release drops the claim. A failed exclusive probe may have dropped the
// shared claim already; closing the file releases whatever remains.
func (c *attachClaim) release() {
	if c == nil || c.f == nil {
		return
	}
	_ = c.f.Close()
}

// attachAnchorPath names the per-user anchor file for a sandbox. The file
// is never removed: an unlink would split concurrent holds between the old
// inode and a recreated file.
func attachAnchorPath(name string) string {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = os.TempDir()
	}
	return filepath.Join(dir, fmt.Sprintf("motte-attach-%d-%s.lock", os.Getuid(), name))
}
