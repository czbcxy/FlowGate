package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/engine"
	"flowgate.local/core/internal/platform"
	"flowgate.local/core/internal/policy"
)

// tool describes one MCP tool: its public JSON Schema surface plus the binding
// to a single flowgated NDJSON RPC method. Write tools only ever reach
// config-level RPC methods — no arbitrary command execution is exposed.
type tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`

	rpcMethod string
	timeout   time.Duration
	// buildParams validates raw MCP arguments and maps them to RPC params.
	// Returning an error aborts the call before any daemon traffic.
	buildParams func(args json.RawMessage) (any, error)
	// project post-processes the raw RPC result (e.g. extract a config section
	// or redact credentials) before it is returned to the AI client.
	project func(raw json.RawMessage) (any, error)
}

func (t *tool) invoke(b *bridge, args json.RawMessage) (any, error) {
	var params any
	if t.buildParams != nil {
		p, err := t.buildParams(args)
		if err != nil {
			return nil, err
		}
		params = p
	}
	var raw json.RawMessage
	if err := b.call(t.rpcMethod, params, &raw, t.timeout); err != nil {
		return nil, err
	}
	if t.project != nil {
		return t.project(raw)
	}
	var out any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("解析引擎响应失败：%w", err)
		}
	}
	return out, nil
}

func objectSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}
func strLenProp(desc string, maxLen int) map[string]any {
	return map[string]any{"type": "string", "description": desc, "maxLength": maxLen}
}
func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}
func enumProp(desc string, vals ...string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": vals}
}
func strListProp(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

const (
	// Free-text argument caps mirrored in the inputSchemas below.
	maxToolLabelLen   = 512             // names / descriptions
	maxToolURLLen     = 2048            // subscription URLs
	maxToolRawTextLen = 4 * 1024 * 1024 // pasted subscription bodies
)

func checkArgLen(label, s string, max int) error {
	if len(s) > max {
		return fmt.Errorf("%s 超出长度上限（%d 字节），收到 %d 字节", label, max, len(s))
	}
	return nil
}

func decodeArgs(args json.RawMessage, v any) error {
	if len(args) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("参数 JSON 解析失败：%w", err)
	}
	return nil
}

// policyMatchSchema describes config.PolicyMatch for the upsert_policy tool.
func policyMatchSchema() map[string]any {
	return map[string]any{
		"type":        "object",
		"description": "匹配条件；非空维度之间为 AND 关系，全部留空则为通配策略",
		"properties": map[string]any{
			"processes":           strListProp("进程名 / Bundle 名 / 路径，如 iTerm.app、git"),
			"include_descendants": boolProp("是否同时匹配子进程（祖先树），默认 true"),
			"domains":             strListProp("精确域名列表"),
			"domain_suffixes":     strListProp("域名后缀列表，如 google.com"),
			"domain_wildcards":    strListProp("域名通配列表，如 *.google.com"),
			"cidrs":               strListProp("目标 CIDR 列表"),
			"ports":               strListProp("端口或区间，如 443、8000-8999"),
			"protocols":           strListProp("协议过滤，仅 tcp / udp"),
		},
	}
}

// tools is the FlowGate MCP tool catalog, ordered read-only first then writes.
func tools() []*tool {
	return []*tool{
		{
			Name:        "flowgate_get_status",
			Description: "查询 FlowGate 引擎运行状态：是否接管中、当前挡位（local_gateway 本地混合网关 / utun_tun TUN 全局接管）、网关地址、utun 接口、通道/策略计数与实时流量速率。",
			InputSchema: objectSchema(map[string]any{}),
			rpcMethod:   "status",
		},
		{
			Name:        "flowgate_list_policies",
			Description: "列出全部流向策略（按优先级排序）与默认出口（未命中任何策略时的兜底通道）。",
			InputSchema: objectSchema(map[string]any{}),
			rpcMethod:   "get_config",
			project: func(raw json.RawMessage) (any, error) {
				var cfg config.Config
				if err := json.Unmarshal(raw, &cfg); err != nil {
					return nil, err
				}
				return map[string]any{
					"policies":       cfg.Policies,
					"default_target": cfg.DefaultTarget,
				}, nil
			},
		},
		{
			Name:        "flowgate_list_tunnels",
			Description: "列出全部出口通道与通道组（Failover / Lowest-RTT / 一致性哈希）。注意：password、uuid 等凭据字段已脱敏为 \"***\"。",
			InputSchema: objectSchema(map[string]any{}),
			rpcMethod:   "get_config",
			project:     projectTunnelsRedacted,
		},
		{
			Name:        "flowgate_list_subscriptions",
			Description: "列出全部订阅：名称、节点总数/可用数、流量配额用量与到期时间。",
			InputSchema: objectSchema(map[string]any{}),
			rpcMethod:   "get_config",
			project: func(raw json.RawMessage) (any, error) {
				var cfg config.Config
				if err := json.Unmarshal(raw, &cfg); err != nil {
					return nil, err
				}
				subs := make([]config.SubscriptionConfig, len(cfg.Subscriptions))
				copy(subs, cfg.Subscriptions)
				for i := range subs {
					subs[i].URL = maskSubscriptionURL(subs[i].URL)
				}
				return map[string]any{"subscriptions": subs}, nil
			},
		},
		{
			Name:        "flowgate_list_connections",
			Description: "列出引擎近期接管的连接快照（含命中策略与 Explain 轨迹），可用于诊断最近的流量走向。",
			InputSchema: objectSchema(map[string]any{
				"include_closed": boolProp("是否包含已关闭的历史连接，默认 false（仅活跃连接）"),
			}),
			rpcMethod: "list_connections",
			buildParams: func(args json.RawMessage) (any, error) {
				var p struct {
					IncludeClosed bool `json:"include_closed"`
				}
				if err := decodeArgs(args, &p); err != nil {
					return nil, err
				}
				return map[string]any{"include_closed": p.IncludeClosed}, nil
			},
		},
		{
			Name:        "flowgate_explain",
			Description: "规则命中沙盒：给定一条模拟流量（域名/IP/端口/进程），返回从策略 #1 到最终出口的逐步评估轨迹与命中原因。",
			InputSchema: objectSchema(map[string]any{
				"protocol":     enumProp("协议", "tcp", "udp"),
				"domain":       strProp("目标域名（与 dest_ip 至少提供一个）"),
				"dest_ip":      strProp("目标 IP（与 domain 至少提供一个）"),
				"dest_port":    intProp("目标端口 1-65535（必填）"),
				"process_name": strProp("可选：发起进程名，用于模拟进程匹配维度"),
			}, "dest_port"),
			rpcMethod:   "explain",
			buildParams: buildExplainParams,
		},
		{
			Name:        "flowgate_diagnose",
			Description: "对单个出口通道执行四级体检（DNS 解析 → TCP 握手 → TLS/代理认证 → 出口连通），返回每阶段耗时与精确失败点。",
			InputSchema: objectSchema(map[string]any{
				"tunnel_id":    strProp("通道 ID 或通道组 ID，也可是 DIRECT / REJECT"),
				"probe_target": strProp("探测目标 host:port，默认 1.1.1.1:443"),
				"timeout_ms":   intProp("超时毫秒数，默认 8000，上限 60000"),
			}, "tunnel_id"),
			rpcMethod:   "diagnose_tunnel",
			timeout:     70 * time.Second,
			buildParams: buildDiagnoseParams,
		},
		{
			Name:        "flowgate_probe_local_proxies",
			Description: "探测本机正在监听的常见本地代理端口（如 7890/7897/1080/10808），返回可接入的 SOCKS5/HTTP 候选。",
			InputSchema: objectSchema(map[string]any{
				"ports": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "integer"},
					"description": "要探测的端口列表（最多 256 个）；留空则使用内置常用端口",
				},
			}),
			rpcMethod:   "probe_local_proxies",
			buildParams: buildProbeParams,
		},
		{
			Name: "flowgate_set_enabled",
			Description: "接管总开关：enabled=true 启动流量接管（按当前挡位监听网关或拉起 TUN），enabled=false 停止接管但守护进程保持在线。" +
				"注意：关闭后已被接管的连接会立即断开，流量恢复直连；TUN 挡位下还会拆除全局路由。",
			InputSchema: objectSchema(map[string]any{
				"enabled": boolProp("true 开启接管，false 停止接管"),
			}, "enabled"),
			rpcMethod:   "set_enabled",
			timeout:     30 * time.Second,
			buildParams: buildSetEnabledParams,
		},
		{
			Name: "flowgate_switch_mode",
			Description: "切换接管挡位：local_gateway（本地 HTTP+SOCKS5 混合网关，免密码）⇄ utun_tun（TUN 全局接管，需已安装提权 Helper）。" +
				"注意：从 utun_tun 切出会拆除 TUN 全局接管，所有透明代理流量立即回落；切换期间活动连接会断开。",
			InputSchema: objectSchema(map[string]any{
				"mode": enumProp("目标挡位", config.ModeLocalGateway, config.ModeUtunTun),
			}, "mode"),
			rpcMethod:   "switch_mode",
			timeout:     30 * time.Second,
			buildParams: buildSwitchModeParams,
		},
		{
			Name:        "flowgate_set_default_target",
			Description: "设置默认出口：未命中任何策略时的兜底通道。可填通道 ID、通道组 ID（如订阅自动优选组）、DIRECT 或 REJECT。",
			InputSchema: objectSchema(map[string]any{
				"target": strProp("目标 ID：通道 / 通道组 / DIRECT / REJECT"),
			}, "target"),
			rpcMethod:   "set_default_target",
			buildParams: buildSetDefaultTargetParams,
		},
		{
			Name: "flowgate_upsert_policy",
			Description: "新增或修改一条流向策略（按 id 匹配；同 id 覆盖，否则追加到末尾，prepend=true 时插到最前）。" +
				"修改立即热生效；target 必须是已存在的通道/通道组 ID 或 DIRECT / REJECT。",
			InputSchema: objectSchema(map[string]any{
				"policy": map[string]any{
					"type":        "object",
					"description": "策略对象",
					"properties": map[string]any{
						"id":          strProp("策略 ID（同 id 覆盖更新）"),
						"name":        strLenProp("策略名称", maxToolLabelLen),
						"enabled":     boolProp("是否启用，默认 false 建议显式传 true"),
						"description": strLenProp("备注", maxToolLabelLen),
						"match":       policyMatchSchema(),
						"target":      strProp("命中后出口：通道/通道组 ID 或 DIRECT / REJECT"),
					},
					"required": []string{"id", "target"},
				},
				"prepend": boolProp("新策略是否插入到列表最前（优先级最高），默认 false 追加到末尾"),
			}, "policy"),
			rpcMethod:   "upsert_policy",
			buildParams: buildUpsertPolicyParams,
			project:     projectConfigRedacted,
		},
		{
			Name:        "flowgate_delete_policy",
			Description: "删除指定 ID 的流向策略。注意：删除后原本命中该策略的流量将回落到后续策略或默认出口，影响立即生效。",
			InputSchema: objectSchema(map[string]any{
				"id": strProp("要删除的策略 ID"),
			}, "id"),
			rpcMethod:   "delete_policy",
			buildParams: buildIDParams("策略"),
			project:     projectConfigRedacted,
		},
		{
			Name:        "flowgate_import_subscription",
			Description: "从订阅 URL（或粘贴的节点分享文本）导入节点，自动生成「订阅优选」最低延迟通道组；set_as_default=true 时同时设为默认出口。",
			InputSchema: objectSchema(map[string]any{
				"url":            strLenProp("订阅链接 http(s)://...（与 raw_text 二选一）", maxToolURLLen),
				"raw_text":       strLenProp("节点分享文本：Base64 URI 列表或含 proxies: 的 YAML", maxToolRawTextLen),
				"name":           strLenProp("订阅显示名，留空自动取", maxToolLabelLen),
				"strategy":       enumProp("自动优选组策略", config.StrategyLowestRTT, config.StrategyFailover, config.StrategyConsistentHash),
				"set_as_default": boolProp("是否将生成的优选组设为默认出口"),
			}),
			rpcMethod:   "import_subscription",
			timeout:     40 * time.Second,
			buildParams: buildImportSubscriptionParams,
			project:     projectSubscriptionImportRedacted,
		},
		{
			Name:        "flowgate_refresh_subscription",
			Description: "按订阅 ID 重新拉取远程订阅并热更新其节点与优选组（仅适用于 URL 导入的订阅）。",
			InputSchema: objectSchema(map[string]any{
				"id": strProp("订阅 ID（可用 flowgate_list_subscriptions 查询）"),
			}, "id"),
			rpcMethod:   "refresh_subscription",
			timeout:     40 * time.Second,
			buildParams: buildIDParams("订阅"),
			project:     projectSubscriptionImportRedacted,
		},
		{
			Name:        "flowgate_delete_subscription",
			Description: "删除订阅及其全部导入节点与自动优选组。注意：引用这些节点的策略会被重置为 DIRECT，默认出口若指向该优选组也会回落 DIRECT。",
			InputSchema: objectSchema(map[string]any{
				"id": strProp("订阅 ID"),
			}, "id"),
			rpcMethod:   "delete_subscription",
			buildParams: buildIDParams("订阅"),
			project:     projectConfigRedacted,
		},
		{
			Name:        "flowgate_speedtest",
			Description: "批量触发通道测速：对指定通道（或全部通道）并发执行四级体检，返回各通道延迟与健康度。",
			InputSchema: objectSchema(map[string]any{
				"tunnel_ids":   strListProp("要测速的通道 ID 列表（最多 256 个）；留空测全部"),
				"probe_target": strProp("探测目标 host:port，默认 1.1.1.1:443"),
				"timeout_ms":   intProp("单通道超时毫秒数，默认 6000，上限 60000"),
			}),
			rpcMethod:   "diagnose_all",
			timeout:     45 * time.Second,
			buildParams: buildSpeedtestParams,
		},
	}
}

// redactTunnel masks credential fields in place — proxy secrets must never
// reach the AI client's context window.
func redactTunnel(t *config.Tunnel) {
	if t.Password != "" {
		t.Password = "***"
	}
	if t.UUID != "" {
		t.UUID = "***"
	}
	if t.Transport != nil && len(t.Transport.Headers) > 0 {
		for k := range t.Transport.Headers {
			t.Transport.Headers[k] = "***"
		}
	}
}

// maskSubscriptionURL strips userinfo, query and fragment: subscription URLs
// routinely embed access tokens in them.
func maskSubscriptionURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return raw
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return u.String()
}

// redactedConfig masks tunnel credentials and subscription-URL secrets in cfg
// — the uniform projection for write-tool responses that echo config back.
func redactedConfig(cfg *config.Config) *config.Config {
	for i := range cfg.Tunnels {
		redactTunnel(&cfg.Tunnels[i])
	}
	for i := range cfg.Subscriptions {
		cfg.Subscriptions[i].URL = maskSubscriptionURL(cfg.Subscriptions[i].URL)
	}
	return cfg
}

// projectConfigRedacted decodes a full-Config RPC result (returned by write
// methods like upsert_policy/delete_policy/delete_subscription) and masks
// credentials before they reach the client.
func projectConfigRedacted(raw json.RawMessage) (any, error) {
	var cfg config.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	return redactedConfig(&cfg), nil
}

// projectSubscriptionImportRedacted decodes SubscriptionImportResult RPC
// results (import/refresh_subscription) and masks credentials in both the
// imported tunnels and the embedded full Config.
func projectSubscriptionImportRedacted(raw json.RawMessage) (any, error) {
	var res engine.SubscriptionImportResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	for i := range res.ImportedTunnels {
		redactTunnel(&res.ImportedTunnels[i])
	}
	res.Subscription.URL = maskSubscriptionURL(res.Subscription.URL)
	if res.Config != nil {
		redactedConfig(res.Config)
	}
	return res, nil
}

// projectTunnelsRedacted returns tunnels + groups with credential fields
// (password, uuid, transport headers) masked so proxy secrets are never
// exposed to the AI client.
func projectTunnelsRedacted(raw json.RawMessage) (any, error) {
	var cfg config.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	tunnels := make([]config.Tunnel, len(cfg.Tunnels))
	copy(tunnels, cfg.Tunnels)
	for i := range tunnels {
		redactTunnel(&tunnels[i])
	}
	return map[string]any{
		"tunnels":       tunnels,
		"tunnel_groups": cfg.TunnelGroups,
	}, nil
}

func buildExplainParams(args json.RawMessage) (any, error) {
	var p struct {
		Protocol    string `json:"protocol"`
		Domain      string `json:"domain"`
		DestIP      string `json:"dest_ip"`
		DestPort    uint16 `json:"dest_port"`
		ProcessName string `json:"process_name"`
	}
	if err := decodeArgs(args, &p); err != nil {
		return nil, err
	}
	if p.DestPort == 0 {
		return nil, errors.New("缺少必填参数 dest_port（目标端口 1-65535）")
	}
	domain := strings.TrimSpace(p.Domain)
	destIP := strings.TrimSpace(p.DestIP)
	if domain == "" && destIP == "" {
		return nil, errors.New("domain 与 dest_ip 至少提供一个")
	}
	flow := policy.FlowMetadata{
		Protocol: strings.ToLower(strings.TrimSpace(p.Protocol)),
		Domain:   domain,
		DestIP:   destIP,
		DestPort: p.DestPort,
	}
	if flow.Protocol == "" {
		flow.Protocol = "tcp"
	}
	if flow.Protocol != "tcp" && flow.Protocol != "udp" {
		return nil, fmt.Errorf("protocol 仅支持 tcp / udp，收到 %q", p.Protocol)
	}
	if domain != "" {
		flow.DomainSource = policy.DomainSourceRequest
	}
	if name := strings.TrimSpace(p.ProcessName); name != "" {
		flow.Process = &platform.ProcessInfo{Name: name}
	}
	return flow, nil
}

func buildDiagnoseParams(args json.RawMessage) (any, error) {
	var p struct {
		TunnelID    string `json:"tunnel_id"`
		ProbeTarget string `json:"probe_target"`
		TimeoutMS   int    `json:"timeout_ms"`
	}
	if err := decodeArgs(args, &p); err != nil {
		return nil, err
	}
	if strings.TrimSpace(p.TunnelID) == "" {
		return nil, errors.New("缺少必填参数 tunnel_id（通道或通道组 ID）")
	}
	if p.TimeoutMS < 0 || p.TimeoutMS > 60000 {
		return nil, fmt.Errorf("timeout_ms 超出范围（0-60000），收到 %d", p.TimeoutMS)
	}
	return map[string]any{
		"tunnel_id":    strings.TrimSpace(p.TunnelID),
		"probe_target": strings.TrimSpace(p.ProbeTarget),
		"timeout_ms":   p.TimeoutMS,
	}, nil
}

func buildProbeParams(args json.RawMessage) (any, error) {
	var p struct {
		Ports []int `json:"ports"`
	}
	if err := decodeArgs(args, &p); err != nil {
		return nil, err
	}
	if len(p.Ports) > 256 {
		return nil, fmt.Errorf("ports 列表过大（最多 256 项），收到 %d", len(p.Ports))
	}
	for _, port := range p.Ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("端口 %d 超出范围（1-65535）", port)
		}
	}
	return map[string]any{"ports": p.Ports}, nil
}

func buildSetEnabledParams(args json.RawMessage) (any, error) {
	var p struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeArgs(args, &p); err != nil {
		return nil, err
	}
	if p.Enabled == nil {
		return nil, errors.New("缺少必填参数 enabled（true 开启接管 / false 停止接管）")
	}
	return map[string]any{"enabled": *p.Enabled}, nil
}

func buildSwitchModeParams(args json.RawMessage) (any, error) {
	var p struct {
		Mode string `json:"mode"`
	}
	if err := decodeArgs(args, &p); err != nil {
		return nil, err
	}
	switch strings.TrimSpace(p.Mode) {
	case config.ModeLocalGateway, config.ModeUtunTun:
		return map[string]any{"mode": strings.TrimSpace(p.Mode)}, nil
	default:
		return nil, fmt.Errorf("mode 必须是 %q 或 %q，收到 %q", config.ModeLocalGateway, config.ModeUtunTun, p.Mode)
	}
}

func buildSetDefaultTargetParams(args json.RawMessage) (any, error) {
	var p struct {
		Target string `json:"target"`
	}
	if err := decodeArgs(args, &p); err != nil {
		return nil, err
	}
	if strings.TrimSpace(p.Target) == "" {
		return nil, errors.New("缺少必填参数 target（通道/通道组 ID 或 DIRECT / REJECT）")
	}
	return map[string]any{"target": strings.TrimSpace(p.Target)}, nil
}

func buildUpsertPolicyParams(args json.RawMessage) (any, error) {
	var p struct {
		Policy  config.Policy `json:"policy"`
		Prepend bool          `json:"prepend"`
	}
	if err := decodeArgs(args, &p); err != nil {
		return nil, err
	}
	if strings.TrimSpace(p.Policy.ID) == "" {
		return nil, errors.New("缺少必填参数 policy.id")
	}
	if strings.TrimSpace(p.Policy.Target) == "" {
		return nil, fmt.Errorf("策略 %q 缺少必填字段 target", p.Policy.ID)
	}
	if err := checkArgLen("policy.name", p.Policy.Name, maxToolLabelLen); err != nil {
		return nil, err
	}
	if err := checkArgLen("policy.description", p.Policy.Description, maxToolLabelLen); err != nil {
		return nil, err
	}
	return map[string]any{"policy": p.Policy, "prepend": p.Prepend}, nil
}

// buildIDParams returns a buildParams for tools whose only argument is a
// required "id" string; what names the resource in Chinese error messages.
func buildIDParams(what string) func(json.RawMessage) (any, error) {
	return func(args json.RawMessage) (any, error) {
		var p struct {
			ID string `json:"id"`
		}
		if err := decodeArgs(args, &p); err != nil {
			return nil, err
		}
		if strings.TrimSpace(p.ID) == "" {
			return nil, fmt.Errorf("缺少必填参数 id（%s ID）", what)
		}
		return map[string]any{"id": strings.TrimSpace(p.ID)}, nil
	}
}

func buildImportSubscriptionParams(args json.RawMessage) (any, error) {
	var p struct {
		URL          string `json:"url"`
		RawText      string `json:"raw_text"`
		Name         string `json:"name"`
		Strategy     string `json:"strategy"`
		SetAsDefault bool   `json:"set_as_default"`
	}
	if err := decodeArgs(args, &p); err != nil {
		return nil, err
	}
	p.URL = strings.TrimSpace(p.URL)
	if p.URL == "" && strings.TrimSpace(p.RawText) == "" {
		return nil, errors.New("url 与 raw_text 至少提供一个（订阅链接或节点分享文本）")
	}
	if err := checkArgLen("url", p.URL, maxToolURLLen); err != nil {
		return nil, err
	}
	if err := checkArgLen("raw_text", p.RawText, maxToolRawTextLen); err != nil {
		return nil, err
	}
	if err := checkArgLen("name", p.Name, maxToolLabelLen); err != nil {
		return nil, err
	}
	if p.URL != "" && !strings.HasPrefix(p.URL, "http://") && !strings.HasPrefix(p.URL, "https://") {
		return nil, fmt.Errorf("url 必须是 http(s):// 链接，收到 %q", p.URL)
	}
	switch strings.TrimSpace(p.Strategy) {
	case "", config.StrategyFailover, config.StrategyLowestRTT, config.StrategyConsistentHash:
	default:
		return nil, fmt.Errorf("strategy 必须是 failover / lowest_rtt / consistent_hash，收到 %q", p.Strategy)
	}
	return map[string]any{
		"url":            p.URL,
		"raw_text":       p.RawText,
		"name":           strings.TrimSpace(p.Name),
		"strategy":       strings.TrimSpace(p.Strategy),
		"set_as_default": p.SetAsDefault,
	}, nil
}

func buildSpeedtestParams(args json.RawMessage) (any, error) {
	var p struct {
		TunnelIDs   []string `json:"tunnel_ids"`
		ProbeTarget string   `json:"probe_target"`
		TimeoutMS   int      `json:"timeout_ms"`
	}
	if err := decodeArgs(args, &p); err != nil {
		return nil, err
	}
	if len(p.TunnelIDs) > 256 {
		return nil, fmt.Errorf("tunnel_ids 列表过大（最多 256 项），收到 %d", len(p.TunnelIDs))
	}
	if p.TimeoutMS < 0 || p.TimeoutMS > 60000 {
		return nil, fmt.Errorf("timeout_ms 超出范围（0-60000），收到 %d", p.TimeoutMS)
	}
	ids := make([]string, 0, len(p.TunnelIDs))
	for _, id := range p.TunnelIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			ids = append(ids, trimmed)
		}
	}
	return map[string]any{
		"tunnel_ids":   ids,
		"probe_target": strings.TrimSpace(p.ProbeTarget),
		"timeout_ms":   p.TimeoutMS,
	}, nil
}
