package launcher

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	msb "github.com/superradcompany/microsandbox/sdk/go"
	"github.com/woefe/motte/internal/project"
	"github.com/woefe/motte/internal/testutil"
)

type fakeGuestRunner struct {
	cmd  string
	args []string
	opts msb.ExecConfig
	out  *msb.ExecOutput
	err  error
}

func (f *fakeGuestRunner) Exec(
	_ context.Context, cmd string, args []string, opts ...msb.ExecOption,
) (*msb.ExecOutput, error) {
	f.cmd = cmd
	f.args = args
	for _, opt := range opts {
		opt(&f.opts)
	}
	return f.out, f.err
}

func TestPrepareGuest(t *testing.T) {
	runner := &fakeGuestRunner{out: &msb.ExecOutput{}}
	if err := prepareGuest(context.Background(), runner, "motte-test"); err != nil {
		t.Fatalf("prepareGuest: %v", err)
	}
	if runner.cmd != "/bin/sh" || len(runner.args) != 2 || runner.args[0] != "-c" {
		t.Errorf("cmd/args = %q %v", runner.cmd, runner.args)
	}
	if !strings.Contains(runner.args[1], "mount --make-rshared /") ||
		!strings.Contains(runner.args[1], "chmod 0666 /dev/fuse /dev/net/tun") {
		t.Errorf("script = %q", runner.args[1])
	}
	if runner.opts.User != "root" {
		t.Errorf("Exec User = %q, want root", runner.opts.User)
	}

	runner.err = errors.New("boom")
	err := prepareGuest(context.Background(), runner, "motte-test")
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("prepareGuest error = %v, want boom", err)
	}
}

// TestLogCreationProgress logs each stage once despite repeated events, and
// closes the returned channel after the event stream drains.
func TestLogCreationProgress(t *testing.T) {
	events := make(chan msb.CreationProgress, 8)
	for _, kind := range []msb.CreationProgressKind{
		msb.CreationProgressPull, msb.CreationProgressPull,
		msb.CreationProgressStartup, msb.CreationProgressStartup,
	} {
		events <- msb.CreationProgress{Kind: kind}
	}
	close(events)

	buf := testutil.SwapLogger(t)
	done := logCreationProgress(events)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("done did not close after the event stream drained")
	}
	for _, msg := range []string{"pulling image", "booting sandbox"} {
		if got := strings.Count(buf.String(), msg); got != 1 {
			t.Errorf("%q logged %d times, want once; log: %s", msg, got, buf.String())
		}
	}
}

// TestLogCreationProgressSkipsUnknownKinds: unknown kinds log nothing but
// still drain and close the channel.
func TestLogCreationProgressSkipsUnknownKinds(t *testing.T) {
	events := make(chan msb.CreationProgress, 2)
	events <- msb.CreationProgress{Kind: "layer"}
	close(events)

	buf := testutil.SwapLogger(t)
	done := logCreationProgress(events)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("done did not close after the event stream drained")
	}
	if got := buf.String(); got != "" {
		t.Errorf("log for unknown events = %q, want empty", got)
	}
}

// TestParseStoredSecrets covers the durable config shapes: raw or inspection
// view, array or map, HostPattern objects or strings, and the injection alias.
func TestParseStoredSecrets(t *testing.T) {
	arrayShape := `{"network":{"secrets":{"secrets":[
		{"env_var":"EXAMPLE_API_KEY","value":"","source":{"kind":"env","var":"MOTTE_SECRET_EXAMPLE_API_KEY"},
		 "allowed_hosts":[{"wildcard":"*.opencode.ai"},{"exact":"api.example.com"}],
		 "substitution":{"headers":true,"header_fields":["authorization"]}},
		{"env_var":"legacy","value":"plaintext","allowed_hosts":["legacy.example.com"],
		 "injection":{"header_fields":["origin"]}}]}}}`
	stored, err := parseStoredSecrets(arrayShape)
	if err != nil {
		t.Fatalf("parseStoredSecrets: %v", err)
	}
	if len(stored) != 2 {
		t.Fatalf("stored = %+v, want 2", stored)
	}
	first := stored[0]
	if first.EnvVar != "EXAMPLE_API_KEY" || first.Value != "" ||
		len(first.Allow) != 2 || first.Allow[0] != "*.opencode.ai" || first.Allow[1] != "api.example.com" ||
		len(first.HeaderFields) != 1 || first.HeaderFields[0] != "authorization" {
		t.Errorf("first = %+v", first)
	}
	if second := stored[1]; second.EnvVar != "legacy" || second.Value != "plaintext" ||
		len(second.Allow) != 1 || second.Allow[0] != "legacy.example.com" ||
		len(second.HeaderFields) != 1 || second.HeaderFields[0] != "origin" {
		t.Errorf("second = %+v", second)
	}

	mapShape := `{"network":{"secrets":{"secrets":{"open_key":
		{"env_var":"OPEN_KEY","value":"","allowed_hosts":[{"exact":"ok.example.com"}]}}}}}`
	stored, err = parseStoredSecrets(mapShape)
	if err != nil {
		t.Fatalf("parseStoredSecrets(map): %v", err)
	}
	if len(stored) != 1 || stored[0].EnvVar != "OPEN_KEY" || stored[0].Allow[0] != "ok.example.com" {
		t.Fatalf("map stored = %+v", stored)
	}

	// The inspection view nests the network document under spec.
	inspectionShape := `{"kind":"local","spec":{"network":{"secrets":{"secrets":[
		{"env_var":"SPEC_KEY","value":"","allowed_hosts":[{"exact":"spec.example.com"}]}]}}}}`
	stored, err = parseStoredSecrets(inspectionShape)
	if err != nil {
		t.Fatalf("parseStoredSecrets(inspection): %v", err)
	}
	if len(stored) != 1 || stored[0].EnvVar != "SPEC_KEY" || stored[0].Allow[0] != "spec.example.com" {
		t.Fatalf("inspection stored = %+v", stored)
	}

	// No secrets section, no entries.
	if stored, err := parseStoredSecrets(`{"network":{}}`); err != nil || stored != nil {
		t.Fatalf("empty config = %v %v", stored, err)
	}
}

// TestSecretDrift compares stored against desired: adds, raw migrations, host
// policy changes, and removals.
func TestSecretDrift(t *testing.T) {
	desired := []project.ResolvedSecret{
		{
			EnvVar:       "a_key",
			HostEnv:      "MOTTE_SECRET_a_key",
			Allow:        []string{"a.example.com"},
			HeaderFields: []string{"authorization"},
		},
		{
			EnvVar:       "b_key",
			HostEnv:      "MOTTE_SECRET_b_key",
			Allow:        []string{"b.example.com"},
			HeaderFields: []string{"authorization"},
		},
	}

	// Nothing stored: everything is an add.
	upsert, remove, migrated := secretDrift(nil, desired)
	if len(upsert) != 2 || len(remove) != 0 || len(migrated) != 0 {
		t.Fatalf("nil stored: upsert/remove/migrated = %+v/%v/%v", upsert, remove, migrated)
	}

	// Matching env-source stored secrets: no drift.
	upsert, remove, migrated = secretDrift([]storedSecret{
		{EnvVar: "a_key", Allow: []string{"a.example.com"}, HeaderFields: []string{"authorization"}},
		{EnvVar: "b_key", Allow: []string{"b.example.com"}, HeaderFields: []string{"authorization"}},
	}, desired)
	if len(upsert) != 0 || len(remove) != 0 || len(migrated) != 0 {
		t.Fatalf("matching: upsert/remove/migrated = %+v/%v/%v", upsert, remove, migrated)
	}

	// Raw plaintext stored value: migrates to an env reference; the desired
	// b_key is not stored, so it is added in the same patch.
	upsert, remove, migrated = secretDrift([]storedSecret{
		{
			EnvVar:       "a_key",
			Value:        "plaintext",
			Allow:        []string{"a.example.com"},
			HeaderFields: []string{"authorization"},
		},
	}, desired)
	if len(upsert) != 2 || upsert[0].EnvVar != "a_key" || upsert[1].EnvVar != "b_key" ||
		len(migrated) != 1 || migrated[0] != "a_key" || len(remove) != 0 {
		t.Fatalf("raw: upsert/remove/migrated = %+v/%v/%v", upsert, remove, migrated)
	}

	// A host mismatch changes the stored rule; b_key is additionally added.
	upsert, remove, migrated = secretDrift([]storedSecret{
		{EnvVar: "a_key", Allow: []string{"other.example.com"}, HeaderFields: []string{"authorization"}},
	}, desired)
	if len(upsert) != 2 || upsert[0].EnvVar != "a_key" || len(migrated) != 0 {
		t.Fatalf("host mismatch: upsert/remove/migrated = %+v/%v/%v", upsert, remove, migrated)
	}

	// Stored secrets not desired are removed.
	upsert, remove, migrated = secretDrift([]storedSecret{{EnvVar: "stale_key"}}, nil)
	if len(upsert) != 0 || len(remove) != 1 || remove[0] != "stale_key" || len(migrated) != 0 {
		t.Fatalf("stale: upsert/remove/migrated = %+v/%v/%v", upsert, remove, migrated)
	}
}

// TestParseStoredSecretsHostPatterns covers every legitimate host-pattern shape
// (the string and object forms) and the malformed shapes that must fail closed.
func TestParseStoredSecretsHostPatterns(t *testing.T) {
	wrap := func(raw string) string {
		return `{"network":{"secrets":{"secrets":[{"env_var":"K","allowed_hosts":[` + raw + `]}]}}}`
	}
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"string any", `"any"`, "any", false},
		{"string exact", `"api.example.com"`, "api.example.com", false},
		{"string wildcard", `"*.opencode.ai"`, "*.opencode.ai", false},
		{"string star", `"*"`, "*", false},
		{"object exact", `{"exact":"api.example.com"}`, "api.example.com", false},
		{"object wildcard", `{"wildcard":"*.opencode.ai"}`, "*.opencode.ai", false},
		{"object any", `{"any":null}`, "*", false},
		{"empty object", `{}`, "", true},
		{"any string", `{"any":"x"}`, "", true},
		{"any number", `{"any":5}`, "", true},
		{"any object", `{"any":{}}`, "", true},
		{"exact number", `{"exact":5}`, "", true},
		{"exact null", `{"exact":null}`, "", true},
		{"wildcard number", `{"wildcard":5}`, "", true},
		{"wildcard null", `{"wildcard":null}`, "", true},
		{"multi tag", `{"exact":"a.example.com","wildcard":"*.b.com"}`, "", true},
		{"any plus exact", `{"any":null,"exact":"a.example.com"}`, "", true},
		{"unknown tag", `{"foo":"bar"}`, "", true},
		{"null", `null`, "", true},
		{"number", `5`, "", true},
		{"bool", `true`, "", true},
		{"array", `["a.example.com"]`, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored, err := parseStoredSecrets(wrap(tc.raw))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseStoredSecrets(%s) = %+v, want error", tc.raw, stored)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseStoredSecrets(%s): %v", tc.raw, err)
			}
			if len(stored) != 1 || len(stored[0].Allow) != 1 || stored[0].Allow[0] != tc.want {
				t.Fatalf("parseStoredSecrets(%s) = %+v, want allow [%q]", tc.raw, stored, tc.want)
			}
		})
	}
}

// TestStoredSecretsFailsClosed checks that a malformed stored config aborts with
// an error naming the sandbox and pointing at --replace, while a well-formed
// config still parses.
func TestStoredSecretsFailsClosed(t *testing.T) {
	malformed := `{"network":{"secrets":{"secrets":[{"env_var":"K","allowed_hosts":[{}]}]}}}`
	_, err := storedSecrets("motte-test", malformed)
	if err == nil {
		t.Fatal("storedSecrets with an empty host pattern: want error")
	}
	for _, want := range []string{"motte-test", "--replace", "host pattern"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err.Error(), want)
		}
	}

	wellFormed := `{"network":{"secrets":{"secrets":[{"env_var":"K","allowed_hosts":[{"exact":"ok.example.com"}]}]}}}`
	stored, err := storedSecrets("motte-test", wellFormed)
	if err != nil || len(stored) != 1 || stored[0].Allow[0] != "ok.example.com" {
		t.Fatalf("storedSecrets(well-formed) = %+v, %v", stored, err)
	}
}
