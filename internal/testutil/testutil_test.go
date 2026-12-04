package testutil

import (
	"testing"

	msb "github.com/superradcompany/microsandbox/sdk/go"
)

// TestAssertRulePortValues proves AssertRule compares port-list elements, not
// just their count: lists of equal length but different values must fail.
func TestAssertRulePortValues(t *testing.T) {
	got := msb.PolicyRule{
		Action:      msb.PolicyActionAllow,
		Direction:   msb.PolicyDirectionEgress,
		Destination: "example.com",
		Protocols:   []msb.PolicyProtocol{msb.PolicyProtocolTCP},
		Ports:       []string{"443", "8443"},
	}
	wrongValues := got
	wrongValues.Ports = []string{"443", "9443"}

	if assertionPasses(t.Name(), func(t *testing.T) { AssertRule(t, got, wrongValues) }) {
		t.Error("AssertRule accepted equal-length port lists with different values")
	}
	if !assertionPasses(t.Name(), func(t *testing.T) { AssertRule(t, got, got) }) {
		t.Error("AssertRule rejected identical rules")
	}
}

// assertionPasses runs f as an isolated test and reports whether it passed, so
// a deliberately failing assertion can be exercised without failing the caller.
func assertionPasses(name string, f func(*testing.T)) bool {
	return testing.RunTests(func(_, _ string) (bool, error) { return true, nil }, []testing.InternalTest{
		{Name: name, F: f},
	})
}
