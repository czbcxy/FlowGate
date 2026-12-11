package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/subscription"
)

// P2 regression: tunnel IDs are derived from node identity (type+host:port),
// not list position, so a provider-side reorder keeps user policies attached.
func TestSubscriptionTunnelIDsStableAcrossReorder(t *testing.T) {
	eng, err := New(config.DefaultConfig())
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer eng.Close()

	node := func(name, typ, addr string) config.Tunnel {
		return config.Tunnel{
			Name:           name,
			Type:           typ,
			Address:        addr,
			Password:       "secret",
			Cipher:         "aes-256-gcm",
			SubscriptionID: "sub-x",
		}
	}
	parsed1 := &subscription.ParseResult{Tunnels: []config.Tunnel{
		node("A", "shadowsocks", "a.example.com:8388"),
		node("B", "trojan", "b.example.com:443"),
		node("C", "shadowsocks", "c.example.com:8388"),
	}}
	res1, err := eng.applySubscriptionPayload(eng.Config(), "sub-x", "prov", "", config.StrategyLowestRTT, false, parsed1, subscription.UserInfo{}, 0)
	if err != nil {
		t.Fatalf("applySubscriptionPayload #1: %v", err)
	}
	idByAddr := make(map[string]string)
	for _, tn := range res1.ImportedTunnels {
		idByAddr[tn.Address] = tn.ID
		if !strings.HasPrefix(tn.ID, "sub-x-") || tn.ID == "sub-x-01" || tn.ID == "sub-x-02" || tn.ID == "sub-x-03" {
			t.Fatalf("tunnel ID %q is positional, expected content hash", tn.ID)
		}
	}

	// User binds a routing policy to node B.
	cfg := eng.Config()
	cfg.Policies = append(cfg.Policies, config.Policy{
		ID:      "pol-b",
		Name:    "B 专属",
		Enabled: true,
		Target:  idByAddr["b.example.com:443"],
	})
	if err := eng.ReloadConfig(cfg); err != nil {
		t.Fatalf("ReloadConfig: %v", err)
	}

	// Provider reorders the list: B, C, A.
	parsed2 := &subscription.ParseResult{Tunnels: []config.Tunnel{
		node("B", "trojan", "b.example.com:443"),
		node("C", "shadowsocks", "c.example.com:8388"),
		node("A", "shadowsocks", "a.example.com:8388"),
	}}
	res2, err := eng.applySubscriptionPayload(eng.Config(), "sub-x", "prov", "", config.StrategyLowestRTT, false, parsed2, subscription.UserInfo{}, 0)
	if err != nil {
		t.Fatalf("applySubscriptionPayload #2: %v", err)
	}
	for _, tn := range res2.ImportedTunnels {
		if idByAddr[tn.Address] != tn.ID {
			t.Fatalf("tunnel ID for %s changed across reorder: %q -> %q", tn.Address, idByAddr[tn.Address], tn.ID)
		}
	}

	// The policy must still point at B's stable ID (not silently reset to DIRECT).
	var found bool
	for _, p := range eng.Config().Policies {
		if p.ID == "pol-b" {
			found = true
			if p.Target != idByAddr["b.example.com:443"] {
				t.Fatalf("policy target = %q, want %q", p.Target, idByAddr["b.example.com:443"])
			}
		}
	}
	if !found {
		t.Fatal("policy pol-b disappeared after subscription refresh")
	}

	// Group members follow the new order but keep the same IDs.
	if len(res2.Group.Members) != 3 || res2.Group.Members[0] != idByAddr["b.example.com:443"] {
		t.Fatalf("group members not reordered as expected: %+v", res2.Group.Members)
	}
}

// P2 regression: subscription node count is capped and truncation is reported.
func TestSubscriptionNodeCapTruncatesAndHints(t *testing.T) {
	eng, err := New(config.DefaultConfig())
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer eng.Close()

	tunnels := make([]config.Tunnel, maxSubscriptionNodes+50)
	for i := range tunnels {
		tunnels[i] = config.Tunnel{
			Name:     fmt.Sprintf("node-%d", i),
			Type:     config.TunnelTypeShadowsocks,
			Address:  fmt.Sprintf("n%d.example.com:8388", i),
			Password: "x",
			Cipher:   "aes-256-gcm",
		}
	}
	parsed := &subscription.ParseResult{Tunnels: tunnels}
	res, err := eng.applySubscriptionPayload(eng.Config(), "sub-cap", "prov", "", config.StrategyLowestRTT, false, parsed, subscription.UserInfo{}, 0)
	if err != nil {
		t.Fatalf("applySubscriptionPayload: %v", err)
	}
	if len(res.ImportedTunnels) != maxSubscriptionNodes {
		t.Fatalf("imported=%d, want %d", len(res.ImportedTunnels), maxSubscriptionNodes)
	}
	var hinted bool
	for _, un := range res.UnsupportedNodes {
		if strings.Contains(un.UnsupportedReason, "已自动截断") {
			hinted = true
		}
	}
	if !hinted {
		t.Fatal("expected truncation hint in UnsupportedNodes")
	}
	if res.Subscription.SupportedCount != maxSubscriptionNodes {
		t.Fatalf("SupportedCount=%d, want %d", res.Subscription.SupportedCount, maxSubscriptionNodes)
	}
}

func TestImportSubscriptionDefaultBlocksPrivateAndLoopbackInitialURLs(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	eng, err := New(config.DefaultConfig())
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer eng.Close()

	for _, rawURL := range []string{
		srv.URL,
		"http://127.0.0.1:8080/sub",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/sub",
		"http://[::1]/sub",
		"http://[::ffff:127.0.0.1]/sub",
		"http://localhost/sub",
	} {
		_, err := eng.ImportSubscription(context.Background(), ImportSubscriptionRequest{URL: rawURL})
		if err == nil || !strings.Contains(err.Error(), "内网或本机") {
			t.Fatalf("ImportSubscription(%q) should reject private/loopback URL, err=%v", rawURL, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("expected zero outbound connections to loopback test server, got %d", hits.Load())
	}
}

func TestSubscriptionTunnelIDDisambiguatesCredentialsAcrossReorder(t *testing.T) {
	eng, err := New(config.DefaultConfig())
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer eng.Close()

	// Two VLESS nodes on the exact same CDN edge host:port with different UUIDs,
	// plus two Trojan nodes on the exact same host:port with different passwords.
	vlessA := config.Tunnel{
		Name:    "CDN Edge VLESS A",
		Type:    config.TunnelTypeVLESS,
		Address: "edge.cdn.example.com:443",
		UUID:    "11111111-1111-4111-8111-111111111111",
		TLS:     config.TLSConfig{Enabled: true, ServerName: "edge.cdn.example.com"},
	}
	vlessB := config.Tunnel{
		Name:    "CDN Edge VLESS B",
		Type:    config.TunnelTypeVLESS,
		Address: "edge.cdn.example.com:443",
		UUID:    "22222222-2222-4222-8222-222222222222",
		TLS:     config.TLSConfig{Enabled: true, ServerName: "edge.cdn.example.com"},
	}
	trojanA := config.Tunnel{
		Name:     "Edge Trojan A",
		Type:     config.TunnelTypeTrojan,
		Address:  "tj.example.com:443",
		Password: "password-alpha",
		TLS:      config.TLSConfig{Enabled: true, ServerName: "tj.example.com"},
	}
	trojanB := config.Tunnel{
		Name:     "Edge Trojan B",
		Type:     config.TunnelTypeTrojan,
		Address:  "tj.example.com:443",
		Password: "password-beta",
		TLS:      config.TLSConfig{Enabled: true, ServerName: "tj.example.com"},
	}

	res1, err := eng.applySubscriptionPayload(
		eng.Config(), "sub-cred", "prov", "", config.StrategyLowestRTT, false,
		&subscription.ParseResult{Tunnels: []config.Tunnel{vlessA, vlessB, trojanA, trojanB}},
		subscription.UserInfo{}, 0,
	)
	if err != nil {
		t.Fatalf("applySubscriptionPayload #1: %v", err)
	}
	idByName := make(map[string]string, 4)
	seen := make(map[string]bool, 4)
	for _, tn := range res1.ImportedTunnels {
		if seen[tn.ID] {
			t.Fatalf("duplicate tunnel ID %q", tn.ID)
		}
		if strings.HasSuffix(tn.ID, "x") && len(tn.ID) > len("sub-cred-")+10 {
			t.Fatalf("distinct credential nodes should not collide into x-suffix fallback: %q", tn.ID)
		}
		seen[tn.ID] = true
		idByName[tn.Name] = tn.ID
	}

	// Bind a policy to vlessB, then reverse input order and re-apply.
	cfg := eng.Config()
	cfg.Policies = append(cfg.Policies, config.Policy{
		ID:      "pol-vless-b",
		Name:    "VLESS B Policy",
		Enabled: true,
		Target:  idByName["CDN Edge VLESS B"],
	})
	if err := eng.ReloadConfig(cfg); err != nil {
		t.Fatalf("ReloadConfig: %v", err)
	}

	res2, err := eng.applySubscriptionPayload(
		eng.Config(), "sub-cred", "prov", "", config.StrategyLowestRTT, false,
		&subscription.ParseResult{Tunnels: []config.Tunnel{trojanB, trojanA, vlessB, vlessA}},
		subscription.UserInfo{}, 0,
	)
	if err != nil {
		t.Fatalf("applySubscriptionPayload #2: %v", err)
	}
	for _, tn := range res2.ImportedTunnels {
		if idByName[tn.Name] != tn.ID {
			t.Fatalf("node %q ID changed after reorder: %q -> %q", tn.Name, idByName[tn.Name], tn.ID)
		}
	}
	if eng.Config().Policies[0].Target != idByName["CDN Edge VLESS B"] {
		t.Fatalf("policy target drifted after reorder: got %q, want %q", eng.Config().Policies[0].Target, idByName["CDN Edge VLESS B"])
	}
}

func TestSubscriptionTunnelIDDisambiguatesTransportAndTLSAcrossReorder(t *testing.T) {
	eng, err := New(config.DefaultConfig())
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer eng.Close()

	base := config.Tunnel{
		Type:    config.TunnelTypeVMess,
		Address: "cdn.example.com:443",
		UUID:    "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
		Cipher:  "auto",
		TLS:     config.TLSConfig{Enabled: true, ServerName: "sni-a.example.com"},
		Transport: &config.TransportConfig{
			Type: config.TransportWS,
			Path: "/ws-a",
			Host: "sni-a.example.com",
		},
	}

	diffWSPath := base
	diffWSPath.Name = "diff-ws-path"
	diffWSPath.Transport = &config.TransportConfig{
		Type: config.TransportWS,
		Path: "/ws-b",
		Host: "sni-a.example.com",
	}

	diffSNI := base
	diffSNI.Name = "diff-sni"
	diffSNI.TLS = config.TLSConfig{Enabled: true, ServerName: "sni-b.example.com"}

	diffTLS := base
	diffTLS.Name = "diff-tls-off"
	diffTLS.TLS = config.TLSConfig{Enabled: false}

	diffTCP := base
	diffTCP.Name = "diff-tcp"
	diffTCP.Transport = &config.TransportConfig{Type: config.TransportTCP}

	base.Name = "base"

	order1 := []config.Tunnel{base, diffWSPath, diffSNI, diffTLS, diffTCP}
	res1, err := eng.applySubscriptionPayload(
		eng.Config(), "sub-tr", "prov", "", config.StrategyLowestRTT, false,
		&subscription.ParseResult{Tunnels: order1},
		subscription.UserInfo{}, 0,
	)
	if err != nil {
		t.Fatalf("applySubscriptionPayload #1: %v", err)
	}
	idByName := make(map[string]string, len(order1))
	seen := make(map[string]bool, len(order1))
	for _, tn := range res1.ImportedTunnels {
		if seen[tn.ID] {
			t.Fatalf("duplicate ID %q for transport/TLS variants", tn.ID)
		}
		seen[tn.ID] = true
		idByName[tn.Name] = tn.ID
	}

	// Reverse order and assert every node retains its exact ID.
	order2 := []config.Tunnel{diffTCP, diffTLS, diffSNI, diffWSPath, base}
	res2, err := eng.applySubscriptionPayload(
		eng.Config(), "sub-tr", "prov", "", config.StrategyLowestRTT, false,
		&subscription.ParseResult{Tunnels: order2},
		subscription.UserInfo{}, 0,
	)
	if err != nil {
		t.Fatalf("applySubscriptionPayload #2: %v", err)
	}
	for _, tn := range res2.ImportedTunnels {
		if idByName[tn.Name] != tn.ID {
			t.Fatalf("variant %q ID changed after reorder: %q -> %q", tn.Name, idByName[tn.Name], tn.ID)
		}
	}
}

func TestSubscriptionTunnelIDExactDuplicateTwinsStillUnique(t *testing.T) {
	eng, err := New(config.DefaultConfig())
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer eng.Close()

	twin := config.Tunnel{
		Name:     "Duplicate Node",
		Type:     config.TunnelTypeShadowsocks,
		Address:  "dup.example.com:8388",
		Password: "same-password",
		Cipher:   "aes-256-gcm",
	}
	res, err := eng.applySubscriptionPayload(
		eng.Config(), "sub-dup", "prov", "", config.StrategyLowestRTT, false,
		&subscription.ParseResult{Tunnels: []config.Tunnel{twin, twin, twin}},
		subscription.UserInfo{}, 0,
	)
	if err != nil {
		t.Fatalf("applySubscriptionPayload exact duplicates: %v", err)
	}
	if len(res.ImportedTunnels) != 3 {
		t.Fatalf("expected 3 tunnels, got %d", len(res.ImportedTunnels))
	}
	seen := make(map[string]bool, 3)
	for _, tn := range res.ImportedTunnels {
		if seen[tn.ID] {
			t.Fatalf("exact duplicates collided on ID %q", tn.ID)
		}
		seen[tn.ID] = true
	}
}
