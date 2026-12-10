package policy

import (
	"strings"
	"testing"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/platform"
)

func boolP(v bool) *bool { return &v }

func TestPolicyEngineAncestorProcessTreeAndExplain(t *testing.T) {
	policies := []config.Policy{
		{
			ID:      "p-disabled",
			Name:    "已禁用测试规则",
			Enabled: false,
			Match:   config.PolicyMatch{DomainSuffixes: []string{"github.com"}},
			Target:  config.TargetReject,
		},
		{
			ID:      "p-lan",
			Name:    "内网直连",
			Enabled: true,
			Match:   config.PolicyMatch{CIDRs: []string{"192.168.0.0/16"}, DomainSuffixes: []string{"local"}},
			Target:  config.TargetDirect,
		},
		{
			ID:      "p-cursor-tree",
			Name:    "Cursor 及其派生子进程走 AI 通道",
			Enabled: true,
			Match: config.PolicyMatch{
				Processes:          []string{"Cursor.app"},
				IncludeDescendants: boolP(true),
				Protocols:          []string{"tcp"},
				Ports:              []string{"443", "8000-8999"},
			},
			Target: "ai-tunnel",
		},
		{
			ID:      "p-openai-domain",
			Name:    "OpenAI 域名后缀",
			Enabled: true,
			Match: config.PolicyMatch{
				DomainSuffixes: []string{"openai.com"},
			},
			Target: "ai-tunnel",
		},
	}

	eng, err := NewEngine(policies, config.TargetDirect)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Simulate `git` spawned inside `Cursor.app` connecting to github.com:443 via SNI.
	gitProc := &platform.ProcessInfo{
		PID:  4512,
		PPID: 1200,
		Name: "git",
		Path: "/usr/bin/git",
		Ancestors: []platform.AncestorInfo{
			{PID: 1200, Name: "zsh", Path: "/bin/zsh"},
			{PID: 900, Name: "Cursor", Path: "/Applications/Cursor.app/Contents/MacOS/Cursor", BundleName: "Cursor.app"},
		},
	}

	res := eng.Explain(FlowMetadata{
		Protocol:     "tcp",
		Domain:       "github.com",
		DomainSource: DomainSourceSNITLS,
		DestIP:       "140.82.121.4",
		DestPort:     443,
		Process:      gitProc,
	})

	if res.UsedDefault || res.FinalTarget != "ai-tunnel" || res.MatchedPolicyID != "p-cursor-tree" {
		t.Fatalf("unexpected explain outcome: %+v", res)
	}
	if res.DomainSource != DomainSourceSNITLS {
		t.Fatalf("expected domain source %s, got %s", DomainSourceSNITLS, res.DomainSource)
	}
	if len(res.Steps) != 3 {
		t.Fatalf("expected 3 evaluation steps (disabled, lan skip, cursor match), got %d: %+v", len(res.Steps), res.Steps)
	}
	if !strings.Contains(res.Steps[0].Reason, "已禁用") {
		t.Fatalf("expected step 1 disabled reason, got %q", res.Steps[0].Reason)
	}
	if res.Steps[1].Matched {
		t.Fatalf("expected step 2 not matched")
	}
	if !res.Steps[2].Matched || !strings.Contains(res.Steps[2].Reason, "祖先进程") || !strings.Contains(res.Steps[2].Reason, "Cursor.app") {
		t.Fatalf("expected step 3 ancestor match explanation, got %q", res.Steps[2].Reason)
	}

	// Verify DomainSuffix Trie matching via Fake-IP source when process does not match Cursor.
	res2 := eng.Explain(FlowMetadata{
		Protocol:     "tcp",
		Domain:       "api.openai.com",
		DomainSource: DomainSourceFakeIP,
		DestIP:       "198.18.0.5",
		DestPort:     443,
		Process:      &platform.ProcessInfo{PID: 99, Name: "curl", Path: "/usr/bin/curl"},
	})
	if res2.MatchedPolicyID != "p-openai-domain" || res2.FinalTarget != "ai-tunnel" || res2.DomainSource != DomainSourceFakeIP {
		t.Fatalf("expected suffix trie hit, got %+v", res2)
	}

	// Verify CIDR direct hit.
	resLAN := eng.Explain(FlowMetadata{
		Protocol: "tcp",
		DestIP:   "192.168.10.22",
		DestPort: 80,
	})
	if resLAN.MatchedPolicyID != "p-lan" || resLAN.FinalTarget != config.TargetDirect {
		t.Fatalf("expected LAN CIDR hit, got %+v", resLAN)
	}

	// Verify fallback to default_target when nothing matches.
	resDef := eng.Explain(FlowMetadata{
		Protocol: "udp",
		Domain:   "example.org",
		DestIP:   "93.184.216.34",
		DestPort: 5353,
	})
	if !resDef.UsedDefault || resDef.FinalTarget != config.TargetDirect || len(resDef.Steps) != 4 {
		t.Fatalf("expected default fallback after 4 steps, got %+v", resDef)
	}
}
