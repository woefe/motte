// The launcher: motte's boot flow. It resolves this directory's project,
// creates or reuses this directory's sandbox via the microsandbox Go SDK,
// converges the sandbox's secrets onto the desired set, and attaches the
// terminal to the workload.
package launcher

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	msb "github.com/superradcompany/microsandbox/sdk/go"
	"github.com/woefe/motte/internal/project"
)

// labelKey is the sandbox label that carries the sandbox config fingerprint
// (image and effective network policy), so a reused VM can be told that its
// config changed.
const labelKey = "motte.policy"

// Boot launches this directory's project sandbox and returns the workload's
// exit code.
func Boot(noPull, replace bool) (int, error) {
	resolved, err := project.ResolveCurrent()
	if err != nil {
		return 1, err
	}
	defer resolved.ClearSecretEnv()

	opts := sandboxOptions(resolved, noPull)

	ctx := context.Background()

	// Reuse the installed msb/libkrunfw pair or install the SDK's pinned
	// runtime to ~/.microsandbox.
	if _, err := msb.EnsureRuntime(ctx, msb.RuntimeConfig{}, msb.InstallOptions{}); err != nil {
		return 1, fmt.Errorf("ensuring the microsandbox runtime: %w", err)
	}

	name := resolved.SandboxName
	state := launchState{secrets: resolved.Secrets, policyFingerprint: resolved.Fingerprint}
	sandbox, err := openSandbox(ctx, name, opts, replace, state)
	resolved.ClearSecretEnv()
	if err != nil {
		return 1, err
	}
	if err := prepareGuest(ctx, sandbox, name); err != nil {
		_ = sandbox.Stop(ctx)
		_ = sandbox.Close()
		return 1, err
	}
	slog.Info("using sandbox", "name", name)

	// Bridge this terminal to the workload; blocks until the workload exits.
	code, attachErr := sandbox.AttachDefault(ctx)

	// Stop always runs, even on attach errors; the named sandbox and its
	// root disk persist across runs.
	if err := sandbox.Stop(ctx); err != nil {
		slog.Error("failed to stop sandbox", "error", err)
	}
	if err := sandbox.Close(); err != nil {
		slog.Warn("failed to close the sandbox handle", "error", err)
	}
	if attachErr != nil {
		return 1, fmt.Errorf("attaching to %s: %w", name, attachErr)
	}
	return code, nil
}

// launchState is the desired state of a launch: the resolved secrets and the
// fingerprint of the image and effective network policy.
type launchState struct {
	secrets           []project.ResolvedSecret
	policyFingerprint string
}

// openSandbox returns a live sandbox for name. With replace set it recreates
// the VM; otherwise it reuses this directory's persisted VM when one exists and
// creates it (logging pull/boot progress) only when none does yet. The
// effective secrets are converged onto the sandbox config after create and on
// every reuse, so drifted or migrated secrets are fixed per launch.
func openSandbox(
	ctx context.Context,
	name string,
	opts []msb.SandboxOption,
	replace bool,
	state launchState,
) (*msb.Sandbox, error) {
	if replace {
		sandbox, err := createSandbox(ctx, name, append(append([]msb.SandboxOption{}, opts...), msb.WithReplace()))
		if err != nil {
			return nil, err
		}
		if err := convergeAfterCreate(ctx, sandbox, state.secrets); err != nil {
			_ = sandbox.Stop(ctx)
			_ = sandbox.Close()
			return nil, err
		}
		return sandbox, nil
	}
	sandbox, err := msb.GetSandbox(ctx, name)
	if err == nil {
		return reuseSandbox(ctx, sandbox, state)
	}
	if !msb.IsKind(err, msb.ErrSandboxNotFound) {
		return nil, fmt.Errorf("looking up sandbox %s: %w", name, err)
	}
	sandbox, createErr := createSandbox(ctx, name, opts)
	if createErr == nil {
		if err := convergeAfterCreate(ctx, sandbox, state.secrets); err != nil {
			_ = sandbox.Stop(ctx)
			_ = sandbox.Close()
			return nil, err
		}
		return sandbox, nil
	}
	if msb.IsKind(createErr, msb.ErrSandboxAlreadyExists) {
		// A concurrent launch created it first; converge on that VM.
		existing, lookupErr := msb.GetSandbox(ctx, name)
		if lookupErr != nil {
			return nil, createErr
		}
		return reuseSandbox(ctx, existing, state)
	}
	return nil, createErr
}

// reuseSandbox converges the desired state onto an existing VM and connects
// to it, starting it when it is stopped.
func reuseSandbox(ctx context.Context, sandbox *msb.Sandbox, state launchState) (*msb.Sandbox, error) {
	if err := convergeOnReuse(ctx, sandbox.Name(), sandbox, state); err != nil {
		_ = sandbox.Close()
		return nil, err
	}
	if err := sandbox.EnsureRunning(ctx); err != nil {
		_ = sandbox.Close()
		return nil, err
	}
	return sandbox, nil
}

// guestRunner is the exec subset of Sandbox used by prepareGuest.
type guestRunner interface {
	Exec(ctx context.Context, cmd string, args []string, opts ...msb.ExecOption) (*msb.ExecOutput, error)
}

// prepareGuest configures shared root mount propagation, an ephemeral /tmp
// mount, and device permissions (/dev/fuse and /dev/net/tun) so rootless
// containers work as the unprivileged sandbox user.
func prepareGuest(ctx context.Context, runner guestRunner, name string) error {
	const script = "mount --make-rshared / && " +
		"(mountpoint -q /tmp || mount -t tmpfs -o mode=1777 tmpfs /tmp) && " +
		"chmod 0666 /dev/fuse /dev/net/tun"
	out, err := runner.Exec(
		ctx,
		"/bin/sh",
		[]string{"-c", script},
		msb.WithExecUser("root"),
	)
	if err != nil {
		return fmt.Errorf("preparing sandbox %s: %w", name, err)
	}
	if !out.Success() {
		return fmt.Errorf("preparing sandbox %s (exit %d): %s", name, out.ExitCode(), strings.TrimSpace(out.Stderr()))
	}
	return nil
}

// convergeAfterCreate applies secrets to a freshly created sandbox. The VM
// booted without them, so the restart policy reboots it with the secrets in
// place. The stored config of a fresh sandbox carries no secrets yet.
func convergeAfterCreate(ctx context.Context, sandbox *msb.Sandbox, desired []project.ResolvedSecret) error {
	if len(desired) == 0 {
		return nil
	}
	plan, err := modifySecrets(ctx, sandbox, sandbox.Name(), nil, desired, msb.ModificationPolicyRestart)
	if err != nil {
		return err
	}
	reportModifications(plan, sandbox.Name())
	return nil
}

// convergeOnReuse diffs the stored sandbox config against the desired secrets
// and fixes drift: a stopped VM gets the persisted patch applied for its next
// start; a running VM gets a note instead (its restart is left to the user).
func convergeOnReuse(ctx context.Context, name string, sandbox *msb.Sandbox, state launchState) error {
	configJSON, err := sandbox.ConfigJSON(ctx)
	if err != nil {
		return fmt.Errorf("sandbox %s: reading the stored config: %w", name, err)
	}
	stored, err := storedSecrets(name, configJSON)
	if err != nil {
		return err
	}
	reportPolicyDrift(ctx, sandbox, state.policyFingerprint)
	status, err := sandbox.Status(ctx)
	if err != nil {
		return fmt.Errorf("sandbox %s: reading the status: %w", name, err)
	}
	if status == msb.SandboxStatusRunning {
		plan, err := modifySecrets(ctx, sandbox, name, stored, state.secrets, msb.ModificationPolicyNextStart)
		if err != nil {
			return err
		}
		if plan != nil {
			slog.Info("sandbox is running; secret changes apply on its next start", "name", name)
		}
		return nil
	}
	if _, err := modifySecrets(ctx, sandbox, name, stored, state.secrets, msb.ModificationPolicyNextStart); err != nil {
		return err
	}
	return nil
}

// storedSecrets parses a reused sandbox's stored config, failing closed on
// malformed data: the error names the sandbox and points at --replace.
func storedSecrets(name, configJSON string) ([]storedSecret, error) {
	stored, err := parseStoredSecrets(configJSON)
	if err != nil {
		return nil, fmt.Errorf("sandbox %s: %w; recreate it with --replace", name, err)
	}
	return stored, nil
}

// reportPolicyDrift tells the user that a reused VM runs an image or network
// policy that is no longer the current one.
func reportPolicyDrift(ctx context.Context, sandbox *msb.Sandbox, fingerprint string) {
	config, err := sandbox.Config(ctx)
	if err != nil || config.Spec.Labels == nil {
		return
	}
	stored, ok := config.Spec.Labels[labelKey]
	if !ok || stored == fingerprint {
		return
	}
	slog.Warn(
		"the project image or network policy changed since this VM was created; recreate it with --replace to apply it",
	)
}

// modifySecrets builds and applies the convergence patch from the drift
// between stored and desired secrets; it is a no-op without drift.
func modifySecrets(ctx context.Context, sandbox *msb.Sandbox, name string, stored []storedSecret,
	desired []project.ResolvedSecret, policy msb.ModificationPolicy,
) (*msb.SandboxModificationPlan, error) {
	upsert, remove, migrated := secretDrift(stored, desired)
	if len(upsert) == 0 && len(remove) == 0 {
		return nil, nil
	}
	for _, envVar := range migrated {
		slog.Info("migrating the stored plaintext secret to a keychain-backed env reference", "secret", envVar)
	}
	plan, err := sandbox.Modify(ctx, msb.ModifyOptions{
		Secrets:       secretModifySpecs(upsert),
		SecretsRemove: remove,
		Policy:        policy,
	})
	if err != nil {
		return nil, fmt.Errorf("applying secrets to sandbox %s: %w", name, err)
	}
	return plan, nil
}

// reportModifications logs a one-line summary of an applied plan.
func reportModifications(plan *msb.SandboxModificationPlan, name string) {
	if plan == nil || len(plan.Changes) == 0 {
		return
	}
	slog.Info("sandbox reboots to apply secret changes", "name", name, "changes", len(plan.Changes))
}

// createSandbox boots a new sandbox, logging creation progress.
func createSandbox(ctx context.Context, name string, opts []msb.SandboxOption) (*msb.Sandbox, error) {
	slog.Info("creating sandbox", "name", name)
	progress, results := msb.CreateSandboxWithProgress(ctx, name, opts...)
	logDone := logCreationProgress(progress)
	result := <-results
	<-logDone
	if result.Err != nil {
		return nil, fmt.Errorf("creating sandbox %s: %w", name, result.Err)
	}
	return result.Sandbox, nil
}

// logCreationProgress logs the image pulling and VM creation.
// Returns a channel closed when the event stream is drained.
func logCreationProgress(events <-chan msb.CreationProgress) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		pulled := false
		booted := false
		for event := range events {
			if event.Kind == msb.CreationProgressPull && !pulled {
				pulled = true
				slog.Info("pulling image")
			} else if event.Kind == msb.CreationProgressStartup && !booted {
				booted = true
				slog.Info("booting sandbox")
			}
		}
	}()
	return done
}

// --- durable sandbox secret parsing and drift -------------------------------

// storedSecret is one secret as recorded in a durable sandbox config.
type storedSecret struct {
	EnvVar       string
	Value        string
	Allow        []string
	HeaderFields []string
}

// parseStoredSecrets extracts the secrets of a stored sandbox config JSON,
// tolerating the durable shapes runtimes have written: the network document
// at the top level or under the inspection `spec`, secrets as an array or
// a map, hosts as HostPattern objects or strings, and `injection` as the
// older spelling of `substitution`.
func parseStoredSecrets(configJSON string) ([]storedSecret, error) {
	if configJSON == "" {
		return nil, nil
	}
	var config struct {
		Network *storedNetwork `json:"network"`
		Spec    *struct {
			Network *storedNetwork `json:"network"`
		} `json:"spec"`
	}
	if err := json.Unmarshal([]byte(configJSON), &config); err != nil {
		return nil, fmt.Errorf("parsing sandbox config: %w", err)
	}
	network := config.Network
	if config.Spec != nil && config.Spec.Network != nil {
		network = config.Spec.Network
	}
	if network == nil || network.Secrets == nil || len(network.Secrets.Secrets) == 0 {
		return nil, nil
	}
	// Secrets are stored as an array or a map keyed by name; select the
	// container by its leading byte so a malformed entry keeps its own error.
	raw := bytes.TrimSpace(network.Secrets.Secrets)
	var docs []storedSecretJSON
	if len(raw) > 0 && raw[0] == '[' {
		if err := json.Unmarshal(raw, &docs); err != nil {
			return nil, fmt.Errorf("parsing sandbox config secrets: %w", err)
		}
	} else {
		// A map keyed by name; fold the keys into the env var slot.
		keyed := map[string]storedSecretJSON{}
		if err := json.Unmarshal(raw, &keyed); err != nil {
			return nil, fmt.Errorf("parsing sandbox config secrets: %w", err)
		}
		for key, doc := range keyed {
			doc.EnvVar = firstNonEmpty(doc.EnvVar, key)
			docs = append(docs, doc)
		}
	}
	var entries []storedSecret
	for _, doc := range docs {
		entries = append(entries, doc.toStoredSecret())
	}
	return entries, nil
}

// storedNetwork is the network document of a stored sandbox config.
type storedNetwork struct {
	Secrets *struct {
		Secrets json.RawMessage `json:"secrets"`
	} `json:"secrets"`
}

// firstNonEmpty returns the first non-empty string.
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// storedSecretJSON mirrors the durable SecretEntry serde shape.
type storedSecretJSON struct {
	Name    string             `json:"name"`
	EnvVar  string             `json:"env_var"`
	Value   string             `json:"value"`
	Allowed []hostPatternValue `json:"allowed_hosts"`
	Allow   []hostPatternValue `json:"allow"`
	Sub     *storedSubJSON     `json:"substitution"`
	Inject  *storedSubJSON     `json:"injection"`
}

func (s storedSecretJSON) toStoredSecret() storedSecret {
	sub := s.Sub
	if sub == nil {
		sub = s.Inject
	}
	var headers []string
	if sub != nil {
		headers = sub.HeaderFields
	}
	return storedSecret{
		EnvVar:       firstNonEmpty(s.EnvVar, s.Name),
		Value:        s.Value,
		Allow:        hostPatternStrings(s.Allowed, s.Allow),
		HeaderFields: headers,
	}
}

// hostPatternStrings joins two field aliases, taking the first non-empty.
func hostPatternStrings(groups ...[]hostPatternValue) []string {
	for _, group := range groups {
		if len(group) > 0 {
			var out []string
			for _, p := range group {
				out = append(out, p.pattern)
			}
			return out
		}
	}
	return nil
}

// storedSubJSON is the substitution (or injection) sub-document.
type storedSubJSON struct {
	HeaderFields []string `json:"header_fields"`
}

// hostPatternValue accepts the shapes `HostPattern` serializes to: a string
// ("any", an exact host, or a "*.suffix") or an externally tagged object
// ({"exact":h}, {"wildcard":h}, {"any":null}). Any other shape is an error, so
// malformed durable data never widens a secret to every host.
type hostPatternValue struct {
	pattern string
}

func (h *hostPatternValue) UnmarshalJSON(data []byte) error {
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("host pattern: %w", err)
	}
	switch v := raw.(type) {
	case string:
		h.pattern = v
		return nil
	case map[string]any:
		// An externally tagged HostPattern object carries exactly one tag.
		if len(v) != 1 {
			break
		}
		if value, ok := v["wildcard"]; ok {
			str, ok := value.(string)
			if !ok {
				return fmt.Errorf("host pattern: wildcard must be a string")
			}
			h.pattern = str
			return nil
		}
		if value, ok := v["exact"]; ok {
			str, ok := value.(string)
			if !ok {
				return fmt.Errorf("host pattern: exact must be a string")
			}
			h.pattern = str
			return nil
		}
		if value, ok := v["any"]; ok {
			if value != nil {
				return fmt.Errorf("host pattern: any must be null")
			}
			h.pattern = "*"
			return nil
		}
	}
	return fmt.Errorf("host pattern: unknown shape %s", string(data))
}

// secretDrift compares the secrets stored in a sandbox config against the
// desired set (both keyed by env var name). It returns the desired secrets to
// upsert, stored secrets to remove, and the upserts that replace a stored raw
// (plaintext) value with a keychain-backed env reference.
func secretDrift(
	stored []storedSecret,
	desired []project.ResolvedSecret,
) (upsert []project.ResolvedSecret, remove, migrated []string) {
	want := make(map[string]project.ResolvedSecret, len(desired))
	for _, spec := range desired {
		want[spec.EnvVar] = spec
	}
	have := make(map[string]bool, len(stored))
	for _, s := range stored {
		if s.EnvVar == "" {
			continue
		}
		have[s.EnvVar] = true
		desired, ok := want[s.EnvVar]
		if !ok {
			remove = append(remove, s.EnvVar)
			continue
		}
		if s.Value != "" {
			// A plaintext value from an older motte build: replace it with
			// the keychain-backed env reference.
			upsert = append(upsert, desired)
			migrated = append(migrated, s.EnvVar)
			continue
		}
		if !slices.Equal(s.Allow, desired.Allow) || !slices.Equal(s.HeaderFields, desired.HeaderFields) {
			upsert = append(upsert, desired)
		}
	}
	for _, spec := range desired {
		if !have[spec.EnvVar] {
			upsert = append(upsert, spec)
		}
	}
	return upsert, remove, migrated
}
