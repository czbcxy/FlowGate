package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/subscription"
)

// ImportSubscriptionRequest describes an RPC or API request to import nodes from a URL or raw text.
type ImportSubscriptionRequest struct {
	URL          string `json:"url,omitempty"`
	RawText      string `json:"raw_text,omitempty"`
	Name         string `json:"name,omitempty"`
	Strategy     string `json:"strategy,omitempty"`
	SetAsDefault bool   `json:"set_as_default,omitempty"`
	UserAgent    string `json:"user_agent,omitempty"`
}

// maxSubscriptionNodes caps how many tunnels a single subscription import may add.
const maxSubscriptionNodes = 2000

// SubscriptionImportResult returns the imported subscription metadata, generated tunnels,
// auto-generated TunnelGroup, unsupported node explanations, and the live reloaded Config.
type SubscriptionImportResult struct {
	Subscription     config.SubscriptionConfig `json:"subscription"`
	ImportedTunnels  []config.Tunnel           `json:"imported_tunnels"`
	Group            *config.TunnelGroup       `json:"group,omitempty"`
	UnsupportedNodes []config.UnsupportedNode  `json:"unsupported_nodes,omitempty"`
	Config           *config.Config            `json:"config"`
}

// ImportSubscription fetches/parses a subscription (remote URL or pasted URI/YAML text),
// merges imported tunnels + an auto-selection TunnelGroup into Config, and hot-reloads the engine.
func (e *Engine) ImportSubscription(ctx context.Context, req ImportSubscriptionRequest) (*SubscriptionImportResult, error) {
	rawURL := strings.TrimSpace(req.URL)
	rawText := strings.TrimSpace(req.RawText)
	if rawURL == "" && rawText == "" {
		return nil, errors.New("请提供订阅链接（URL）或节点分享文本")
	}

	var (
		parsed        *subscription.ParseResult
		userInfo      subscription.UserInfo
		intervalHrs   int
		suggestedName string
		err           error
	)

	if rawURL != "" {
		fetched, ferr := e.fetchSubscription(ctx, rawURL, req.UserAgent)
		if ferr != nil {
			return nil, ferr
		}
		parsed = fetched.Parsed
		userInfo = fetched.UserInfo
		intervalHrs = fetched.UpdateIntervalHrs
		suggestedName = fetched.SuggestedName
	} else {
		parsed, err = subscription.ParseContent([]byte(rawText))
		if err != nil {
			return nil, err
		}
		suggestedName = "手动导入节点"
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = suggestedName
	}
	if name == "" {
		name = "我的订阅"
	}

	strategy := strings.TrimSpace(req.Strategy)
	switch strategy {
	case config.StrategyFailover, config.StrategyLowestRTT, config.StrategyConsistentHash:
	default:
		strategy = config.StrategyLowestRTT
	}

	curCfg := e.Config()

	// If the exact same URL already exists, update that subscription in place.
	subID := ""
	if rawURL != "" {
		for _, existing := range curCfg.Subscriptions {
			if existing.URL == rawURL {
				subID = existing.ID
				if strings.TrimSpace(req.Name) == "" && existing.Name != "" {
					name = existing.Name
				}
				break
			}
		}
	}
	if subID == "" {
		subID = generateSubscriptionID(curCfg)
	}

	return e.applySubscriptionPayload(curCfg, subID, name, rawURL, strategy, req.SetAsDefault, parsed, userInfo, intervalHrs)
}

// RefreshSubscription re-fetches an existing URL-backed subscription by ID and hot-reloads its nodes.
func (e *Engine) RefreshSubscription(ctx context.Context, subID string) (*SubscriptionImportResult, error) {
	subID = strings.TrimSpace(subID)
	if subID == "" {
		return nil, errors.New("missing subscription id")
	}
	curCfg := e.Config()
	var target *config.SubscriptionConfig
	for i := range curCfg.Subscriptions {
		if curCfg.Subscriptions[i].ID == subID {
			cp := curCfg.Subscriptions[i]
			target = &cp
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("未找到订阅 %q", subID)
	}
	if strings.TrimSpace(target.URL) == "" {
		return nil, fmt.Errorf("订阅「%s」为本地文本导入，没有可刷新的远程链接", target.Name)
	}

	fetched, err := e.fetchSubscription(ctx, target.URL, "")
	if err != nil {
		return nil, err
	}

	strategy := config.StrategyLowestRTT
	for _, g := range curCfg.TunnelGroups {
		if g.ID == target.GroupID {
			strategy = g.Strategy
			break
		}
	}
	return e.applySubscriptionPayload(
		curCfg,
		target.ID,
		target.Name,
		target.URL,
		strategy,
		false,
		fetched.Parsed,
		fetched.UserInfo,
		fetched.UpdateIntervalHrs,
	)
}

// DeleteSubscription removes a subscription, its imported tunnels, and its auto-generated group,
// scrubbing any dangling policy/defaultTarget references before hot-reloading.
func (e *Engine) DeleteSubscription(subID string) (*config.Config, error) {
	subID = strings.TrimSpace(subID)
	if subID == "" {
		return nil, errors.New("missing subscription id")
	}
	cfg := e.Config()
	found := false
	groupID := ""
	nextSubs := make([]config.SubscriptionConfig, 0, len(cfg.Subscriptions))
	for _, s := range cfg.Subscriptions {
		if s.ID == subID {
			found = true
			groupID = s.GroupID
			continue
		}
		nextSubs = append(nextSubs, s)
	}
	if !found {
		return nil, fmt.Errorf("未找到订阅 %q", subID)
	}
	cfg.Subscriptions = nextSubs

	removedIDs := make(map[string]bool)
	if groupID != "" {
		removedIDs[groupID] = true
	}
	nextTunnels := make([]config.Tunnel, 0, len(cfg.Tunnels))
	for _, t := range cfg.Tunnels {
		if t.SubscriptionID == subID {
			removedIDs[t.ID] = true
			continue
		}
		nextTunnels = append(nextTunnels, t)
	}
	cfg.Tunnels = nextTunnels

	scrubRemovedTargets(cfg, removedIDs)

	if err := e.ReloadConfig(cfg); err != nil {
		return nil, err
	}
	return e.Config(), nil
}

// ProbeLocalProxies discovers active local SOCKS5/HTTP proxy ports, excluding FlowGate's own gateway port.
func (e *Engine) ProbeLocalProxies(ctx context.Context, ports []int) []subscription.LocalProxyCandidate {
	excludePort := 0
	if gwAddr := e.GatewayAddr(); gwAddr != "" {
		if _, pStr, err := net.SplitHostPort(gwAddr); err == nil {
			excludePort, _ = strconv.Atoi(pStr)
		}
	}
	return subscription.ProbeLocalProxies(ctx, ports, excludePort)
}

// DiagnoseAll executes bounded-concurrency 4-stage diagnostics across the requested tunnel IDs
// (or all configured tunnels when tunnelIDs is empty).
func (e *Engine) DiagnoseAll(ctx context.Context, tunnelIDs []string, probeTarget string, timeoutMS int) []DiagnosticReport {
	if len(tunnelIDs) == 0 {
		cfg := e.Config()
		tunnelIDs = make([]string, 0, len(cfg.Tunnels))
		for _, t := range cfg.Tunnels {
			tunnelIDs = append(tunnelIDs, t.ID)
		}
	}
	if len(tunnelIDs) == 0 {
		return []DiagnosticReport{}
	}
	perTimeout := time.Duration(timeoutMS) * time.Millisecond
	if perTimeout <= 0 {
		perTimeout = 6 * time.Second
	}

	results := make([]DiagnosticReport, len(tunnelIDs))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, tid := range tunnelIDs {
		wg.Add(1)
		go func(idx int, id string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = DiagnosticReport{
					TunnelID: id,
					Summary:  "诊断已取消",
				}
				return
			}
			dctx, cancel := context.WithTimeout(ctx, perTimeout)
			results[idx] = e.DiagnoseTunnel(dctx, id, probeTarget)
			cancel()
		}(i, tid)
	}
	wg.Wait()
	return results
}

func (e *Engine) applySubscriptionPayload(
	cfg *config.Config,
	subID, name, rawURL, strategy string,
	setAsDefault bool,
	parsed *subscription.ParseResult,
	userInfo subscription.UserInfo,
	intervalHrs int,
) (*SubscriptionImportResult, error) {
	groupID := "group-" + subID

	if len(parsed.Tunnels) > maxSubscriptionNodes {
		parsed.Tunnels = parsed.Tunnels[:maxSubscriptionNodes]
		parsed.UnsupportedNodes = append(parsed.UnsupportedNodes, config.UnsupportedNode{
			Name:              "订阅节点过多",
			Protocol:          "subscription",
			UnsupportedReason: fmt.Sprintf("订阅节点数超过 %d 个上限，已自动截断", maxSubscriptionNodes),
		})
	}

	// Build freshly imported tunnels with deterministic unique IDs scoped to subID.
	usedIDs := make(map[string]bool, len(cfg.Tunnels))
	removedOldIDs := make(map[string]bool)
	retainedTunnels := make([]config.Tunnel, 0, len(cfg.Tunnels))
	for _, t := range cfg.Tunnels {
		if t.SubscriptionID == subID {
			removedOldIDs[t.ID] = true
			continue
		}
		retainedTunnels = append(retainedTunnels, t)
		usedIDs[t.ID] = true
	}

	imported := make([]config.Tunnel, 0, len(parsed.Tunnels))
	memberIDs := make([]string, 0, len(parsed.Tunnels))
	for i, t := range parsed.Tunnels {
		id := stableTunnelID(subID, t)
		for usedIDs[id] {
			id += "x"
		}
		usedIDs[id] = true
		delete(removedOldIDs, id)

		t.ID = id
		t.SubscriptionID = subID
		if strings.TrimSpace(t.Name) == "" {
			t.Name = fmt.Sprintf("%s #%d", name, i+1)
		}
		if t.DialTimeoutMS <= 0 {
			t.DialTimeoutMS = 5000
		}
		imported = append(imported, t)
		memberIDs = append(memberIDs, id)
	}

	cfg.Tunnels = append(retainedTunnels, imported...)

	var createdGroup *config.TunnelGroup
	if len(memberIDs) > 0 {
		grp := config.TunnelGroup{
			ID:               groupID,
			Name:             fmt.Sprintf("订阅优选 (%s)", name),
			Strategy:         strategy,
			Members:          memberIDs,
			ProbeTarget:      "1.1.1.1:443",
			ProbeIntervalSec: 60,
			FailThreshold:    2,
			CooldownSec:      30,
		}
		replaced := false
		for i := range cfg.TunnelGroups {
			if cfg.TunnelGroups[i].ID == groupID {
				cfg.TunnelGroups[i] = grp
				replaced = true
				break
			}
		}
		if !replaced {
			cfg.TunnelGroups = append(cfg.TunnelGroups, grp)
		}
		createdGroup = &grp
	} else {
		removedOldIDs[groupID] = true
	}

	if len(removedOldIDs) > 0 {
		scrubRemovedTargets(cfg, removedOldIDs)
	}

	if setAsDefault && createdGroup != nil {
		cfg.DefaultTarget = createdGroup.ID
	}

	subMeta := config.SubscriptionConfig{
		ID:                subID,
		Name:              name,
		URL:               rawURL,
		NodePrefix:        subID,
		GroupID:           "",
		UploadBytes:       userInfo.UploadBytes,
		DownloadBytes:     userInfo.DownloadBytes,
		UsedBytes:         userInfo.UsedBytes,
		TotalBytes:        userInfo.TotalBytes,
		ExpireUnix:        userInfo.ExpireUnix,
		UpdateIntervalHrs: intervalHrs,
		UpdatedAt:         time.Now().UTC().Format(time.RFC3339),
		NodeCount:         len(imported) + len(parsed.UnsupportedNodes),
		SupportedCount:    len(imported),
		UnsupportedCount:  len(parsed.UnsupportedNodes),
		UnsupportedNodes:  parsed.UnsupportedNodes,
	}
	if createdGroup != nil {
		subMeta.GroupID = createdGroup.ID
	}

	subReplaced := false
	for i := range cfg.Subscriptions {
		if cfg.Subscriptions[i].ID == subID {
			cfg.Subscriptions[i] = subMeta
			subReplaced = true
			break
		}
	}
	if !subReplaced {
		cfg.Subscriptions = append(cfg.Subscriptions, subMeta)
	}

	if err := e.ReloadConfig(cfg); err != nil {
		return nil, err
	}

	return &SubscriptionImportResult{
		Subscription:     subMeta,
		ImportedTunnels:  imported,
		Group:            createdGroup,
		UnsupportedNodes: parsed.UnsupportedNodes,
		Config:           e.Config(),
	}, nil
}

// stableTunnelID derives a deterministic ID from the node's normalized
// identity, credentials, TLS, and transport parameters rather than its list
// position. Including credential and transport fields disambiguates nodes that
// share the same type + host:port (e.g., CDN edge nodes with distinct UUIDs,
// passwords, WS paths, or SNIs) so provider-side reorders cannot swap collision
// suffixes or silently rebind user policies. True duplicate entries with
// identical identity, credentials, and transport still fall back to collision
// suffixes in applySubscriptionPayload.
func stableTunnelID(subID string, t config.Tunnel) string {
	h := sha256.New()
	writeHashField := func(k, v string) {
		_, _ = fmt.Fprintf(h, "%s=%d:%s\n", k, len(v), v)
	}

	typ := strings.ToLower(strings.TrimSpace(t.Type))
	writeHashField("type", typ)
	writeHashField("addr", strings.ToLower(strings.TrimSpace(t.Address)))
	writeHashField("user", strings.TrimSpace(t.Username))
	writeHashField("pass", t.Password)

	cipher := strings.ToLower(strings.TrimSpace(t.Cipher))
	switch typ {
	case config.TunnelTypeShadowsocks:
		if norm, ok := config.NormalizeShadowsocksCipher(t.Cipher); ok {
			cipher = norm
		}
	case config.TunnelTypeVMess:
		if norm, ok := config.NormalizeVMessCipher(t.Cipher); ok {
			cipher = norm
		}
	}
	writeHashField("cipher", cipher)

	uuidVal := strings.ToLower(strings.TrimSpace(t.UUID))
	if parsed, err := config.ParseUUID(uuidVal); err == nil {
		uuidVal = hex.EncodeToString(parsed[:])
	}
	writeHashField("uuid", uuidVal)
	writeHashField("alter_id", strconv.Itoa(t.AlterID))
	writeHashField("flow", strings.ToLower(strings.TrimSpace(t.Flow)))

	writeHashField("tls", boolBit(t.TLS.Enabled))
	writeHashField("sni", strings.ToLower(strings.TrimSpace(t.TLS.ServerName)))
	writeHashField("skip_verify", boolBit(t.TLS.InsecureSkipVerify))
	alpnNorm := make([]string, 0, len(t.TLS.ALPN))
	for _, a := range t.TLS.ALPN {
		if v := strings.TrimSpace(a); v != "" {
			alpnNorm = append(alpnNorm, v)
		}
	}
	writeHashField("alpn_count", strconv.Itoa(len(alpnNorm)))
	for i, a := range alpnNorm {
		writeHashField(fmt.Sprintf("alpn[%d]", i), a)
	}

	trType := config.TransportTCP
	trPath := ""
	trHost := ""
	var trHeaders []string
	if t.Transport != nil {
		if v := strings.ToLower(strings.TrimSpace(t.Transport.Type)); v != "" {
			trType = v
		}
		trPath = strings.TrimSpace(t.Transport.Path)
		trHost = strings.ToLower(strings.TrimSpace(t.Transport.Host))
		if len(t.Transport.Headers) > 0 {
			type kv struct {
				lk string
				rk string
				v  string
			}
			pairs := make([]kv, 0, len(t.Transport.Headers))
			for k, v := range t.Transport.Headers {
				pairs = append(pairs, kv{
					lk: strings.ToLower(strings.TrimSpace(k)),
					rk: k,
					v:  strings.TrimSpace(v),
				})
			}
			sort.Slice(pairs, func(i, j int) bool {
				if pairs[i].lk != pairs[j].lk {
					return pairs[i].lk < pairs[j].lk
				}
				return pairs[i].rk < pairs[j].rk
			})
			trHeaders = make([]string, 0, len(pairs)*2)
			for _, p := range pairs {
				trHeaders = append(trHeaders, p.lk, p.v)
			}
		}
	}
	writeHashField("tr_type", trType)
	writeHashField("tr_path", trPath)
	writeHashField("tr_host", trHost)
	writeHashField("tr_hdr_count", strconv.Itoa(len(trHeaders)/2))
	for i := 0; i+1 < len(trHeaders); i += 2 {
		writeHashField(fmt.Sprintf("tr_hdr_k[%d]", i/2), trHeaders[i])
		writeHashField(fmt.Sprintf("tr_hdr_v[%d]", i/2), trHeaders[i+1])
	}

	sum := h.Sum(nil)
	return fmt.Sprintf("%s-%s", subID, hex.EncodeToString(sum[:5]))
}

func boolBit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func scrubRemovedTargets(cfg *config.Config, removed map[string]bool) {
	// Drop chains referencing removed hops and mark those chain IDs removed as well.
	changed := true
	for changed {
		changed = false
		nextTunnels := make([]config.Tunnel, 0, len(cfg.Tunnels))
		for _, t := range cfg.Tunnels {
			if t.Type == config.TunnelTypeChain {
				bad := false
				for _, hop := range t.Chain {
					if removed[hop] {
						bad = true
						break
					}
				}
				if bad {
					removed[t.ID] = true
					changed = true
					continue
				}
			}
			nextTunnels = append(nextTunnels, t)
		}
		cfg.Tunnels = nextTunnels
	}

	// Scrub tunnel groups: remove groups marked removed or with no remaining members.
	nextGroups := make([]config.TunnelGroup, 0, len(cfg.TunnelGroups))
	for _, g := range cfg.TunnelGroups {
		if removed[g.ID] {
			continue
		}
		keptMembers := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			if !removed[m] {
				keptMembers = append(keptMembers, m)
			}
		}
		if len(keptMembers) == 0 {
			removed[g.ID] = true
			continue
		}
		g.Members = keptMembers
		nextGroups = append(nextGroups, g)
	}
	cfg.TunnelGroups = nextGroups

	// Reset any policies, proxy DNS, or default target pointing to removed IDs.
	for i := range cfg.Policies {
		if removed[cfg.Policies[i].Target] {
			cfg.Policies[i].Target = config.TargetDirect
		}
	}
	if removed[cfg.DNS.UpstreamProxy.TunnelID] {
		cfg.DNS.UpstreamProxy.TunnelID = ""
	}
	if removed[cfg.DefaultTarget] {
		cfg.DefaultTarget = config.TargetDirect
	}
}

func (e *Engine) fetchSubscription(ctx context.Context, rawURL, userAgent string) (*subscription.FetchResult, error) {
	if e.subFetcher != nil {
		return e.subFetcher(ctx, rawURL, e.binder, userAgent)
	}
	return subscription.Fetch(ctx, rawURL, e.binder, userAgent)
}

func generateSubscriptionID(cfg *config.Config) string {
	existing := make(map[string]bool, len(cfg.Subscriptions))
	for _, s := range cfg.Subscriptions {
		existing[s.ID] = true
	}
	for {
		var b [4]byte
		_, _ = rand.Read(b[:])
		id := "sub-" + hex.EncodeToString(b[:])
		if !existing[id] {
			return id
		}
	}
}
