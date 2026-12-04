package policies

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	msb "github.com/superradcompany/microsandbox/sdk/go"
	"github.com/woefe/motte/internal/testutil"
)

// TestExtendAllow checks that ExtendAllow deduplicates entries while preserving
// order.
func TestExtendAllow(t *testing.T) {
	initial := []string{"dns", "*.github.com"}
	extended := ExtendAllow(initial, []string{"*.github.com", "extra.example.com"})
	testutil.AssertAllowUnique(t, extended)
	want := []string{"dns", "*.github.com", "extra.example.com"}
	if !slices.Equal(extended, want) {
		t.Errorf("extended = %v, want %v", extended, want)
	}
}

// TestValidateGroupName checks the slug rule for policy group names.
func TestValidateGroupName(t *testing.T) {
	for _, ok := range []string{"work-vpn", "golang", "corp1", "a-b-c"} {
		if err := ValidateGroupName(ok); err != nil {
			t.Errorf("ValidateGroupName(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", "Work", "work_vpn", "-work", "work-", "work--vpn", "a/b", ".."} {
		if err := ValidateGroupName(bad); err == nil {
			t.Errorf("ValidateGroupName(%q) = nil, want an error", bad)
		}
	}
}

// TestTemplateAndReadGroup covers the policy group skeleton and strict reading.
func TestTemplateAndReadGroup(t *testing.T) {
	testutil.IsolatedConfigDir(t)
	tmpl, err := Template("work-vpn")
	if err != nil {
		t.Fatalf("Template: %v", err)
	}
	if !strings.Contains(tmpl, "# motte policy group — work-vpn") || !strings.Contains(tmpl, "---\nallow:") {
		t.Errorf("Template = %q, want header, document marker, and allow:", tmpl)
	}
	testutil.WriteConfigFile(t, "policies/work-vpn.yaml", tmpl)
	entries, err := ReadGroup("work-vpn")
	if err != nil || len(entries) != 0 {
		t.Fatalf("ReadGroup(template) = %v, %v; want empty without error", entries, err)
	}

	testutil.WriteConfigFile(t, "policies/work-vpn.yaml", "allow:\n  - \"*.corp.example.com\"\n")
	entries, err = ReadGroup("work-vpn")
	if err != nil || len(entries) != 1 || entries[0] != "*.corp.example.com" {
		t.Fatalf("ReadGroup = %v, %v", entries, err)
	}

	if _, err := ReadGroup("missing"); !errors.Is(err, ErrGroupNotFound) {
		t.Errorf("ReadGroup(missing) = %v, want ErrGroupNotFound", err)
	}
}

// TestParseAllowRule covers the CLI rule grammar: the semantic dns target,
// groups, wildcards, IPs and CIDRs, protocols, ports, and the error hints.
// Rejected entries must fail closed with an error naming the entry; accepted
// entries must keep producing exactly the same rule as before.
func TestParseAllowRule(t *testing.T) {
	allowEgress := func(destination string) *msb.PolicyRule {
		return &msb.PolicyRule{
			Action:      msb.PolicyActionAllow,
			Direction:   msb.PolicyDirectionEgress,
			Destination: destination,
		}
	}
	allowTCP := func(destination string, ports ...string) *msb.PolicyRule {
		rule := allowEgress(destination)
		rule.Protocols = []msb.PolicyProtocol{msb.PolicyProtocolTCP}
		rule.Ports = ports
		return rule
	}
	allowUDP := func(destination string, ports ...string) *msb.PolicyRule {
		rule := allowEgress(destination)
		rule.Protocols = []msb.PolicyProtocol{msb.PolicyProtocolUDP}
		rule.Ports = ports
		return rule
	}
	dnsWith := func(protocols ...msb.PolicyProtocol) *msb.PolicyRule {
		rule := testutil.DNSRule
		rule.Protocols = protocols
		return &rule
	}
	tests := []struct {
		entry  string
		want   *msb.PolicyRule
		wantRe string // expected error substring
	}{
		// The semantic dns target.
		{entry: "dns", want: &testutil.DNSRule},
		{entry: "dns:any", want: &testutil.DNSRule},
		{entry: "dns:any:53", want: &testutil.DNSRule},
		{entry: "dns:tcp", want: dnsWith(msb.PolicyProtocolTCP)},
		{entry: "dns:udp", want: dnsWith(msb.PolicyProtocolUDP)},
		{entry: "dns:tcp:53", want: dnsWith(msb.PolicyProtocolTCP)},
		{entry: "dns:udp:any", want: dnsWith(msb.PolicyProtocolUDP)},
		{entry: "dns:udp:5353", wantRe: "fixed to port 53"},
		{entry: "dns:sctp", wantRe: "supports"},
		{entry: "dns:x:y:z", wantRe: "trailing"},

		// Group keywords.
		{entry: "public", want: allowEgress("public")},
		{entry: "private", want: allowEgress("private")},
		{entry: "loopback", want: allowEgress("loopback")},
		{entry: "link-local", want: allowEgress("link-local")},
		{entry: "multicast", want: allowEgress("multicast")},
		{entry: "host", want: allowEgress("host")},
		{entry: "meta", want: allowEgress("metadata")},
		{entry: "any", want: allowEgress("*")},
		{entry: "any:tcp:443", want: allowTCP("*", "443")},

		// IPv4/IPv6 addresses and CIDRs, including bracketed IPv6.
		{entry: "1.1.1.1", want: allowEgress("1.1.1.1")},
		{entry: "192.168.1.10:tcp:443", want: allowTCP("192.168.1.10", "443")},
		{entry: "10.0.0.0/8", want: allowEgress("10.0.0.0/8")},
		{entry: "0.0.0.0/0", want: allowEgress("0.0.0.0/0")},
		{entry: "[2001:db8::1]", want: allowEgress("2001:db8::1")},
		{entry: "[2001:db8::/32]", want: allowEgress("2001:db8::/32")},
		{entry: "[2001:db8::1]:tcp:443", want: allowTCP("2001:db8::1", "443")},
		{entry: "[::1]:udp:53", want: allowUDP("::1", "53")},
		{entry: "[2001:db8::1]:any:80-90", want: &msb.PolicyRule{
			Action: msb.PolicyActionAllow, Direction: msb.PolicyDirectionEgress,
			Destination: "2001:db8::1", Ports: []string{"80-90"},
		}},
		{entry: "[192.168.0.1]", wantRe: "IPv6"},
		{entry: "[unclosed", wantRe: "unclosed"},

		// Wildcards and the *.name / suffix= / domain= spellings.
		{entry: "*.github.com", want: allowEgress(".github.com")},
		{entry: "*.corp.example.com", want: allowEgress(".corp.example.com")},
		{entry: "*.com", want: allowEgress(".com")},
		{entry: "*.example.com.", want: allowEgress(".example.com.")},
		{entry: "suffix=example.com", want: allowEgress(".example.com")},
		{entry: "suffix=corp.example.com", want: allowEgress(".corp.example.com")},
		{entry: "domain=example.com", want: allowEgress("example.com")},
		{entry: "domain=localhost", want: allowEgress("localhost")},
		{entry: "domain=_dmarc.example.com", want: allowEgress("_dmarc.example.com")},

		// Exact domains.
		{entry: "go.dev", want: allowEgress("go.dev")},
		{entry: "a-b.example.com", want: allowEgress("a-b.example.com")},
		{entry: "EXAMPLE.COM", want: allowEgress("EXAMPLE.COM")},
		{entry: "example.com.", want: allowEgress("example.com.")},

		// Protocols and ports.
		{entry: "host:tcp:9931", want: allowTCP("host", "9931")},
		{entry: "public:tcp:1", want: allowTCP("public", "1")},
		{entry: "public:tcp:65535", want: allowTCP("public", "65535")},
		{entry: "public:tcp:8000-9000", want: allowTCP("public", "8000-9000")},
		{entry: "public:tcp:1-65535", want: allowTCP("public", "1-65535")},
		{entry: "example.com:443", wantRe: "did you mean"},
		{entry: "example.com:fast", wantRe: "not a recognized protocol"},
		{entry: "example:tcp", wantRe: "ambiguous"},
		{entry: "weird:host:tcp:53", wantRe: "trailing"},
		{entry: "public:tcp:99999", wantRe: "invalid port"},
		{entry: "public:tcp:443-80", wantRe: "lo must be <= hi"},

		// Fail-closed: empty or malformed targets that would widen egress.
		{entry: "*.", wantRe: "empty suffix"},
		{entry: "suffix=", wantRe: "empty suffix"},
		{entry: "domain=", wantRe: "empty domain"},
		{entry: "*.*", wantRe: "invalid host"},
		{entry: "*.*.example.com", wantRe: "invalid host"},
		{entry: "suffix=*.example.com", wantRe: "invalid host"},
		{entry: "example..com", wantRe: "invalid host"},
		{entry: "domain=example..com", wantRe: "invalid host"},

		// Fail-closed: spaces and other invalid host characters, every spelling.
		{entry: "*.a b", wantRe: "invalid host"},
		{entry: "*.a b:tcp:443", wantRe: "invalid host"},
		{entry: "*.a\tb", wantRe: "invalid host"},
		{entry: "suffix=a b", wantRe: "invalid host"},
		{entry: "domain=a b", wantRe: "invalid host"},
		{entry: "a b.com", wantRe: "invalid host"},
		{entry: "example.com ", wantRe: "invalid host"},

		// Fail-closed: port 0, single and range endpoints.
		{entry: "public:tcp:0", wantRe: "port 0"},
		{entry: "public:tcp:0-80", wantRe: "port 0"},
		{entry: "public:tcp:80-0", wantRe: "port 0"},
		{entry: "public:tcp:0-0", wantRe: "port 0"},
		{entry: "[2001:db8::1]:udp:0", wantRe: "port 0"},
		{entry: "domain=example.com:tcp:0", wantRe: "port 0"},
	}
	for _, test := range tests {
		got, err := ParseAllowRule(test.entry)
		if test.wantRe != "" {
			if err == nil || !strings.Contains(err.Error(), test.wantRe) {
				t.Errorf("ParseAllowRule(%q) error = %v, want containing %q", test.entry, err, test.wantRe)
			} else if !strings.Contains(err.Error(), fmt.Sprintf("%q", test.entry)) {
				t.Errorf("ParseAllowRule(%q) error = %v, want it to name the entry", test.entry, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseAllowRule(%q) = %v", test.entry, err)
			continue
		}
		testutil.AssertRule(t, got, *test.want)
	}
}

// TestReadGroupFileRejectsInvalidEntries checks that fail-closed rule errors
// surface at config-read time, naming the group file and the offending entry.
func TestReadGroupFileRejectsInvalidEntries(t *testing.T) {
	testutil.IsolatedConfigDir(t)
	path, err := GroupPath("bad")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []string{"*.", "suffix=", "domain=", "*.*", "*.a b", "domain=a b", "host:tcp:0", "host:tcp:0-80"} {
		testutil.WriteConfigFile(t, "policies/bad.yaml", fmt.Sprintf("allow:\n  - %q\n", entry))
		_, err := ReadGroupFile(path)
		if err == nil || !strings.Contains(err.Error(), entry) || !strings.Contains(err.Error(), path) {
			t.Errorf("ReadGroupFile(%q) = %v, want error naming entry and path %q", entry, err, path)
		}
	}
}
