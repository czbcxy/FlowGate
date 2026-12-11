package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfigAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig failed validation: %v", err)
	}

	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal default config: %v", err)
	}
	parsed, err := ParseJSON(raw)
	if err != nil {
		t.Fatalf("ParseJSON(default): %v", err)
	}
	if parsed.SchemaVersion != SchemaVersion {
		t.Fatalf("expected schema_version %q, got %q", SchemaVersion, parsed.SchemaVersion)
	}
}

func TestConfigValidationErrors(t *testing.T) {
	t.Run("unknown target in policy", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Policies = []Policy{{
			ID:      "p1",
			Name:    "bad",
			Enabled: true,
			Target:  "nonexistent",
		}}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for unknown policy target")
		}
	})

	t.Run("chain cycle detected", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Tunnels = []Tunnel{
			{ID: "c1", Name: "c1", Type: TunnelTypeChain, Chain: []string{"c2", "t1"}},
			{ID: "c2", Name: "c2", Type: TunnelTypeChain, Chain: []string{"c1", "t1"}},
			{ID: "t1", Name: "t1", Type: TunnelTypeSOCKS5, Address: "127.0.0.1:1080"},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for cyclic tunnel chain")
		}
	})

	t.Run("allow_lan false rejects non-loopback listen addresses", func(t *testing.T) {
		for _, badAddr := range []string{"0.0.0.0:7890", ":7890", "192.168.1.10:7890", "[::]:7890"} {
			cfg := DefaultConfig()
			cfg.Engine.LocalGateway.AllowLAN = false
			cfg.Engine.LocalGateway.ListenAddr = badAddr
			if err := cfg.Validate(); err == nil {
				t.Errorf("expected Validate() to reject %q when allow_lan=false", badAddr)
			}
		}
		for _, okAddr := range []string{"127.0.0.1:7890", "[::1]:7890", "localhost:7890"} {
			cfg := DefaultConfig()
			cfg.Engine.LocalGateway.AllowLAN = false
			cfg.Engine.LocalGateway.ListenAddr = okAddr
			if err := cfg.Validate(); err != nil {
				t.Errorf("expected Validate() to accept loopback %q when allow_lan=false, got: %v", okAddr, err)
			}
		}
		cfgLAN := DefaultConfig()
		cfgLAN.Engine.LocalGateway.AllowLAN = true
		cfgLAN.Engine.LocalGateway.ListenAddr = "0.0.0.0:7890"
		if err := cfgLAN.Validate(); err != nil {
			t.Errorf("expected Validate() to accept 0.0.0.0:7890 when allow_lan=true, got: %v", err)
		}
	})

	t.Run("valid 2-hop chain and tunnel group", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Tunnels = []Tunnel{
			{ID: "hop1", Name: "hop1", Type: TunnelTypeSOCKS5, Address: "127.0.0.1:1080"},
			{ID: "hop2", Name: "hop2", Type: TunnelTypeHTTP, Address: "127.0.0.1:8080"},
			{ID: "chain1", Name: "2-hop", Type: TunnelTypeChain, Chain: []string{"hop1", "hop2"}},
		}
		cfg.TunnelGroups = []TunnelGroup{
			{
				ID:       "grp1",
				Name:     "Primary Failover",
				Strategy: StrategyFailover,
				Members:  []string{"chain1", "hop1"},
			},
		}
		cfg.Policies = []Policy{
			{
				ID:      "p1",
				Name:    "test",
				Enabled: true,
				Match:   PolicyMatch{Ports: []string{"443", "8000-8999"}, Protocols: []string{"tcp"}},
				Target:  "grp1",
			},
		}
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid config, got: %v", err)
		}
	})
}

func TestAllSixScenarioTemplates(t *testing.T) {
	list := ListTemplates()
	if len(list) != 6 {
		t.Fatalf("expected 6 scenario templates, got %d", len(list))
	}
	expectedNames := map[string]bool{
		"AI 工具分流":          false,
		"开发终端与 Git 走指定通道": false,
		"指定 App 强制走公司通道":  false,
		"某 App 彻底拦截断网":    false,
		"内网与本地直连优先":       false,
		"仅浏览器走代理":         false,
	}
	for _, info := range list {
		if _, ok := expectedNames[info.Name]; !ok {
			t.Errorf("unexpected template name %q", info.Name)
		}
		expectedNames[info.Name] = true
		cfg, err := BuildTemplate(info.ID, TemplateOptions{
			ProxyAddress: "127.0.0.1:1080",
			CorpAddress:  "10.0.0.2:8080",
			TargetApps:   []string{"Slack.app"},
			BlockedApps:  []string{"Telemetry.app"},
		})
		if err != nil {
			t.Fatalf("BuildTemplate(%q) failed: %v", info.ID, err)
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("marshal template %q: %v", info.ID, err)
		}
		if _, err := ParseJSON(raw); err != nil {
			t.Fatalf("round-trip ParseJSON(%q) failed: %v", info.ID, err)
		}
	}
	for name, seen := range expectedNames {
		if !seen {
			t.Errorf("missing expected template %q", name)
		}
	}
}

func TestJSONSchemaFileIsValidJSON(t *testing.T) {
	schemaPath := filepath.Join("..", "..", "..", "spec", "flowgate-config.schema.json")
	data, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read schema %s: %v", schemaPath, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("schema is not valid JSON: %v", err)
	}
	if doc["title"] != "FlowGate Configuration Schema" {
		t.Fatalf("unexpected schema title: %v", doc["title"])
	}

	// Verify engine.rpc.socket_mode explicitly documents POSIX-only scope and
	// Windows Named Pipe SDDL DACL behavior.
	defs, _ := doc["$defs"].(map[string]any)
	engineCfg, _ := defs["EngineConfig"].(map[string]any)
	engineProps, _ := engineCfg["properties"].(map[string]any)
	rpcCfg, _ := engineProps["rpc"].(map[string]any)
	rpcProps, _ := rpcCfg["properties"].(map[string]any)
	socketMode, _ := rpcProps["socket_mode"].(map[string]any)
	desc, _ := socketMode["description"].(string)
	if !strings.Contains(desc, "Windows") || !strings.Contains(desc, "SDDL") || !strings.Contains(desc, "Unix Domain Socket") {
		t.Fatalf("expected engine.rpc.socket_mode description to document POSIX Unix Domain Socket scope and Windows SDDL DACL non-effect, got: %q", desc)
	}
	socketPath, _ := rpcProps["socket_path"].(map[string]any)
	pathDesc, _ := socketPath["description"].(string)
	if !strings.Contains(pathDesc, "Named Pipe") || !strings.Contains(pathDesc, "Unix Domain Socket") {
		t.Fatalf("expected engine.rpc.socket_path description to cover both Unix Domain Socket and Windows Named Pipe, got: %q", pathDesc)
	}
}

func TestConfigSocketModeValidationContract(t *testing.T) {
	for _, valid := range []string{"0600", "0660", "0640", "0666"} {
		cfg := DefaultConfig()
		cfg.Engine.RPC.SocketMode = valid
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() unexpectedly rejected valid socket_mode %q: %v", valid, err)
		}
	}
	for _, invalid := range []string{"660", "0888", "06600", "abc", "rw-rw----"} {
		cfg := DefaultConfig()
		cfg.Engine.RPC.SocketMode = invalid
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate() unexpectedly accepted invalid socket_mode %q", invalid)
		}
	}
}
