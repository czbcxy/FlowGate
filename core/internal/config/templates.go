package config

import "fmt"

const (
	TemplateAIToolsRouting    = "ai_tools_routing"
	TemplateDevTerminalGit    = "dev_terminal_git"
	TemplateAppCorpTunnel     = "app_corp_tunnel"
	TemplateAppBlockNetwork   = "app_block_network"
	TemplateLANLocalDirect    = "lan_local_direct_first"
	TemplateBrowserOnlyProxy  = "browser_only_proxy"
)

// TemplateInfo describes a built-in FlowGate scenario template.
type TemplateInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
}

// TemplateOptions customizes parameters when materializing a scenario template.
type TemplateOptions struct {
	Mode            string   `json:"mode,omitempty"`
	ProxyAddress    string   `json:"proxy_address,omitempty"`
	ProxyType       string   `json:"proxy_type,omitempty"`
	CorpAddress     string   `json:"corp_address,omitempty"`
	TargetApps      []string `json:"target_apps,omitempty"`
	BlockedApps     []string `json:"blocked_apps,omitempty"`
	PrimaryTunnelID string   `json:"primary_tunnel_id,omitempty"`
	CorpTunnelID    string   `json:"corp_tunnel_id,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

// ListTemplates returns metadata for all 6 built-in scenario templates.
func ListTemplates() []TemplateInfo {
	return []TemplateInfo{
		{
			ID:          TemplateAIToolsRouting,
			Name:        "AI 工具分流",
			Description: "将 Cursor/Claude/OpenAI/Gemini 等 AI 工具及常见 AI API 域名定向至指定出口通道，其余流量直连。",
			Category:    "AI & 效率",
		},
		{
			ID:          TemplateDevTerminalGit,
			Name:        "开发终端与 Git 走指定通道",
			Description: "将终端（iTerm2/Terminal/Ghostty/Warp）及其派生的 git/ssh/node/go/python 子进程定向至开发通道。",
			Category:    "开发工程",
		},
		{
			ID:          TemplateAppCorpTunnel,
			Name:        "指定 App 强制走公司通道",
			Description: "将指定企业应用及其子进程流量强制路由到公司出口通道，其他系统流量保持直连。",
			Category:    "企业办公",
		},
		{
			ID:          TemplateAppBlockNetwork,
			Name:        "某 App 彻底拦截断网",
			Description: "对指定应用及其所有派生子进程立即执行 REJECT 断网策略，阻断全部 TCP/UDP 外联。",
			Category:    "安全控制",
		},
		{
			ID:          TemplateLANLocalDirect,
			Name:        "内网与本地直连优先",
			Description: "优先保证 RFC 1918 私网、回环及 .local/.lan/.internal 域名走物理网卡直连，公网流量按默认通道出口。",
			Category:    "网络基础",
		},
		{
			ID:          TemplateBrowserOnlyProxy,
			Name:        "仅浏览器走代理",
			Description: "仅将 Safari/Chrome/Arc/Firefox/Brave 等浏览器进程流量转发至代理通道，其他系统与开发工具直连。",
			Category:    "轻量代理",
		},
	}
}

// BuildTemplate generates a validated Config for one of the 6 built-in scenarios.
func BuildTemplate(id string, opts TemplateOptions) (*Config, error) {
	cfg := DefaultConfig()
	if opts.Mode != "" {
		cfg.Engine.Mode = opts.Mode
	}
	proxyType := opts.ProxyType
	if proxyType == "" {
		proxyType = TunnelTypeSOCKS5
	}
	proxyAddr := opts.ProxyAddress
	if proxyAddr == "" {
		proxyAddr = "127.0.0.1:1080"
	}
	corpAddr := opts.CorpAddress
	if corpAddr == "" {
		corpAddr = "10.10.0.1:8080"
	}
	primaryID := opts.PrimaryTunnelID
	if primaryID == "" {
		primaryID = "primary-proxy"
	}
	corpID := opts.CorpTunnelID
	if corpID == "" {
		corpID = "corp-gateway"
	}

	lanDirectPolicy := Policy{
		ID:          "lan-direct",
		Name:        "内网与本地直连",
		Enabled:     true,
		Description: "RFC 1918 私网、回环及本地域名始终直连",
		Match: PolicyMatch{
			CIDRs:          DefaultLocalDirectCIDRs(),
			DomainSuffixes: []string{"local", "lan", "internal", "home.arpa"},
		},
		Target: TargetDirect,
	}

	switch id {
	case TemplateAIToolsRouting:
		cfg.ProfileName = "AI 工具分流"
		cfg.Tunnels = []Tunnel{
			{
				ID:             primaryID,
				Name:           "AI 专用出口通道",
				Type:           proxyType,
				Address:        proxyAddr,
				UDPEnabled:     false,
				QUICFastReject: true,
				DialTimeoutMS:  5000,
			},
		}
		cfg.Policies = []Policy{
			lanDirectPolicy,
			{
				ID:          "ai-apps",
				Name:        "AI 桌面客户端及子进程",
				Enabled:     true,
				Description: "Cursor、Claude、ChatGPT、Antigravity 等 AI 客户端及其派生进程走 AI 通道",
				Match: PolicyMatch{
					Processes: []string{
						"Cursor.app",
						"Claude.app",
						"ChatGPT.app",
						"Windsurf.app",
						"codex",
						"claude",
					},
					IncludeDescendants: boolPtr(true),
				},
				Target: primaryID,
			},
			{
				ID:          "ai-domains",
				Name:        "AI 服务域名分流",
				Enabled:     true,
				Description: "主流大模型 API 与控制台域名走 AI 通道",
				Match: PolicyMatch{
					DomainSuffixes: []string{
						"openai.com",
						"chatgpt.com",
						"anthropic.com",
						"claude.ai",
						"googleapis.com",
						"generativelanguage.googleapis.com",
						"cursor.sh",
						"cursor.com",
						"githubcopilot.com",
						"huggingface.co",
					},
				},
				Target: primaryID,
			},
		}
		cfg.DefaultTarget = TargetDirect

	case TemplateDevTerminalGit:
		cfg.ProfileName = "开发终端与 Git 走指定通道"
		cfg.Tunnels = []Tunnel{
			{
				ID:             primaryID,
				Name:           "开发代理通道",
				Type:           proxyType,
				Address:        proxyAddr,
				UDPEnabled:     false,
				QUICFastReject: true,
				DialTimeoutMS:  5000,
			},
		}
		cfg.Policies = []Policy{
			lanDirectPolicy,
			{
				ID:          "dev-terminals",
				Name:        "终端应用与派生 CLI 工具",
				Enabled:     true,
				Description: "通过祖先进程树自动覆盖终端派生的 git/ssh/go/npm/pip 等子进程",
				Match: PolicyMatch{
					Processes: []string{
						"Terminal.app",
						"iTerm.app",
						"Ghostty.app",
						"Warp.app",
						"WezTerm.app",
						"git",
						"git-remote-https",
						"ssh",
					},
					IncludeDescendants: boolPtr(true),
				},
				Target: primaryID,
			},
			{
				ID:          "dev-registries",
				Name:        "代码托管与包仓库域名",
				Enabled:     true,
				Description: "GitHub、Go Proxy、npm、PyPI 等研发常用仓库走开发通道",
				Match: PolicyMatch{
					DomainSuffixes: []string{
						"github.com",
						"githubusercontent.com",
						"proxy.golang.org",
						"npmjs.org",
						"pypi.org",
						"crates.io",
					},
				},
				Target: primaryID,
			},
		}
		cfg.DefaultTarget = TargetDirect

	case TemplateAppCorpTunnel:
		cfg.ProfileName = "指定 App 强制走公司通道"
		apps := opts.TargetApps
		if len(apps) == 0 {
			apps = []string{"Slack.app", "Lark.app", "Microsoft Teams.app", "Zoom.us.app"}
		}
		cfg.Tunnels = []Tunnel{
			{
				ID:             corpID,
				Name:           "公司安全出口通道",
				Type:           TunnelTypeHTTP,
				Address:        corpAddr,
				UDPEnabled:     false,
				QUICFastReject: true,
				DialTimeoutMS:  5000,
			},
		}
		cfg.Policies = []Policy{
			{
				ID:          "corp-target-apps",
				Name:        "指定企业应用强制走公司通道",
				Enabled:     true,
				Description: "命中应用及其子进程全部经由公司出口通道转发",
				Match: PolicyMatch{
					Processes:          apps,
					IncludeDescendants: boolPtr(true),
				},
				Target: corpID,
			},
			lanDirectPolicy,
		}
		cfg.DefaultTarget = TargetDirect

	case TemplateAppBlockNetwork:
		cfg.ProfileName = "某 App 彻底拦截断网"
		blocked := opts.BlockedApps
		if len(blocked) == 0 {
			blocked = []string{"SampleBlockedApp.app"}
		}
		cfg.Policies = []Policy{
			{
				ID:          "block-target-apps",
				Name:        "目标应用彻底断网拦截",
				Enabled:     true,
				Description: "命中进程及其子进程全部执行 REJECT 立即断开",
				Match: PolicyMatch{
					Processes:          blocked,
					IncludeDescendants: boolPtr(true),
				},
				Target: TargetReject,
			},
			lanDirectPolicy,
		}
		cfg.DefaultTarget = TargetDirect

	case TemplateLANLocalDirect:
		cfg.ProfileName = "内网与本地直连优先"
		cfg.Tunnels = []Tunnel{
			{
				ID:             primaryID,
				Name:           "默认公网出口通道",
				Type:           proxyType,
				Address:        proxyAddr,
				UDPEnabled:     true,
				QUICFastReject: false,
				DialTimeoutMS:  5000,
			},
		}
		cfg.Policies = []Policy{
			{
				ID:          "rfc1918-direct",
				Name:        "私网 CIDR 优先直连",
				Enabled:     true,
				Description: "RFC 1918 / RFC 6598 / 链路本地 / 回环网段走物理网卡直连",
				Match: PolicyMatch{
					CIDRs: DefaultLocalDirectCIDRs(),
				},
				Target: TargetDirect,
			},
			{
				ID:          "local-domains-direct",
				Name:        "本地及内网后缀域名优先直连",
				Enabled:     true,
				Description: "local/lan/internal/corp 等内网域名直连不走代理",
				Match: PolicyMatch{
					Domains:        []string{"localhost"},
					DomainSuffixes: []string{"local", "lan", "internal", "home.arpa", "corp"},
				},
				Target: TargetDirect,
			},
		}
		cfg.DefaultTarget = primaryID

	case TemplateBrowserOnlyProxy:
		cfg.ProfileName = "仅浏览器走代理"
		cfg.Tunnels = []Tunnel{
			{
				ID:             primaryID,
				Name:           "浏览器代理通道",
				Type:           proxyType,
				Address:        proxyAddr,
				UDPEnabled:     false,
				QUICFastReject: true,
				DialTimeoutMS:  5000,
			},
		}
		cfg.Policies = []Policy{
			lanDirectPolicy,
			{
				ID:          "browsers-proxy",
				Name:        "主流浏览器进程走代理通道",
				Enabled:     true,
				Description: "仅浏览器及其渲染/网络 helper 子进程走代理，其他应用全部直连",
				Match: PolicyMatch{
					Processes: []string{
						"Safari.app",
						"Google Chrome.app",
						"Arc.app",
						"Firefox.app",
						"Brave Browser.app",
						"Microsoft Edge.app",
					},
					IncludeDescendants: boolPtr(true),
				},
				Target: primaryID,
			},
		}
		cfg.DefaultTarget = TargetDirect

	default:
		return nil, fmt.Errorf("unknown scenario template %q", id)
	}

	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("template %q produced invalid config: %w", id, err)
	}
	return cfg, nil
}
