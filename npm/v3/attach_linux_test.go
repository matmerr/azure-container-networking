package networkpolicy

import "testing"

func TestApplyRejectsInvalidOptions(t *testing.T) {
	tests := []struct {
		name    string
		policy  *Policy
		options ApplyOptions
	}{
		{"nil policy", nil, ApplyOptions{InterfaceIndex: 1, PinPath: "/unused"}},
		{"missing interface", &Policy{}, ApplyOptions{PinPath: "/unused"}},
		{"missing pin", &Policy{}, ApplyOptions{InterfaceIndex: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.policy.Apply(tt.options); err == nil {
				t.Fatal("expected validation to fail before accessing the kernel")
			}
		})
	}
}
