package legacyiptables

import "testing"

func TestSavedProtocolOrderMatchesHistoricalManifest(t *testing.T) {
	tests := []struct{ saved, planned string }{
		{
			"-p tcp -m set --match-set N3npmv3_63ffc001c_g9c8fda03 src -m tcp --dport 8080 -j RETURN",
			"-m set --match-set N3npmv3_63ffc001c_g9c8fda03 src -p tcp --dport 8080 -j RETURN",
		},
		{
			"-p udp -m set --match-set N3npmv3_412345678_g12345678 dst -m udp --dport 80:90 -j RETURN",
			"-m set --match-set N3npmv3_412345678_g12345678 dst -p udp --dport 80:90 -j RETURN",
		},
		{"-p tcp -m tcp --dport 8080 -j RETURN", "-p tcp --dport 8080 -j RETURN"},
	}
	for _, test := range tests {
		got := canonicalRule(test.saved)
		if got != test.planned {
			t.Fatalf("saved rule differs from original planner fingerprint:\ngot %s\nwant %s", got, test.planned)
		}
		if canonicalRule(test.planned) != test.planned {
			t.Fatal("planner normalization is not idempotent")
		}
	}
}
