//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package launcher

// attachClaim is a no-op stand-in where flock is unavailable: every exit is
// treated as the last one, preserving stop-on-exit behavior.
type attachClaim struct{}

// claimAttach reports a claim that never blocks and always reads as last.
func claimAttach(string) (*attachClaim, error) { return &attachClaim{}, nil }

// isLast always reports true; without cross-terminal claims every terminal
// stops the sandbox on exit.
func (c *attachClaim) isLast() bool { return true }

// release drops the no-op claim.
func (c *attachClaim) release() {}
