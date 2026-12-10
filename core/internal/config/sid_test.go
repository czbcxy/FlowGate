package config

import (
	"strings"
	"testing"
)

func TestValidateWindowsSIDAndPipePath(t *testing.T) {
	validCases := []struct {
		in   string
		want string
	}{
		{"S-1-5-18", "S-1-5-18"},
		{"S-1-5-21-3623811015-3361044348-30300820-1013", "S-1-5-21-3623811015-3361044348-30300820-1013"},
		{"s-1-5-21-100-200-300-1001", "S-1-5-21-100-200-300-1001"},
		{" S-1-12-1-123456789-987654321-111111111-222222222 ", "S-1-12-1-123456789-987654321-111111111-222222222"},
	}
	for _, tc := range validCases {
		got, err := ValidateAllowedUserSID(tc.in)
		if err != nil {
			t.Errorf("ValidateAllowedUserSID(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ValidateAllowedUserSID(%q) = %q, want %q", tc.in, got, tc.want)
		}
		pipe, err := PipePathForSID(tc.in)
		if err != nil {
			t.Errorf("PipePathForSID(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if pipe != `\\.\pipe\FlowGate-`+tc.want {
			t.Errorf("PipePathForSID(%q) = %q", tc.in, pipe)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		"*",
		"WD",
		"AU",
		"S-1-1-0",                             // Everyone
		"S-1-5-7",                             // Anonymous
		"S-1-5-11",                            // Authenticated Users
		"S-1-5-32-545",                        // Builtin Users
		"S-2-5-21-1-2-3-1001",                 // wrong revision
		"S-1-5",                               // missing sub-authority
		"S-1-5-21-100-200)(A;;GA;;;WD",        // SDDL injection
		"S-1-5-21-100-200;S-1-1-0",            // separator injection
		"S-1-5-21-100-4294967296",             // uint32 overflow
		"S-1-5-021-100",                       // leading zero
		"S-1-5-21-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", // > 15 sub-authorities
		"S-1-5-21-abc-1001",
		`\\.\pipe\FlowGate-S-1-5-21-1-2-3-1001`,
	}
	for _, raw := range invalidCases {
		if got, err := ValidateAllowedUserSID(raw); err == nil {
			t.Errorf("ValidateAllowedUserSID(%q) unexpectedly succeeded with %q", raw, got)
		}
	}
}

func TestConfigAllowsWindowsAdapterName(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Engine.Mode = ModeUtunTun
	cfg.Engine.Utun.InterfaceName = "FlowGate"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected FlowGate adapter name to validate cleanly, got: %v", err)
	}
	if !strings.EqualFold(cfg.Engine.Utun.InterfaceName, "FlowGate") {
		t.Fatalf("unexpected interface name: %q", cfg.Engine.Utun.InterfaceName)
	}
}
