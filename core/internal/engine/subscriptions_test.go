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
