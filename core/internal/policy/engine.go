// Package policy implements FlowGate's ordered traffic routing policy engine,
// reverse-label domain suffix Trie, ancestor process tree matching, and
// step-by-step Explain(FlowMetadata) trace generator.
package policy

import (
	"fmt"
	"net/netip"
	"path"
	"strings"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/platform"
)

const (
	DomainSourceNone     = "none"
	DomainSourceFakeIP   = "fake_ip"
	DomainSourceSNITLS   = "sni_tls"
	DomainSourceSNIQUIC  = "sni_quic"
	DomainSourceHTTPHost = "http_host"
	DomainSourceRequest  = "request"
)

// FlowMetadata describes a single network connection or flow to be evaluated.
type FlowMetadata struct {
	Protocol     string                `json:"protocol"` // "tcp" or "udp"
	Domain       string                `json:"domain,omitempty"`
	DomainSource string                `json:"domain_source,omitempty"`
	DestIP       string                `json:"dest_ip,omitempty"`
	DestPort     uint16                `json:"dest_port"`
	Process      *platform.ProcessInfo `json:"process,omitempty"`
}

// PolicyEvalStep records the outcome and explanation for one policy during Explain.
type PolicyEvalStep struct {
	Index      int    `json:"index"`
	PolicyID   string `json:"policy_id"`
	PolicyName string `json:"policy_name"`
	Enabled    bool   `json:"enabled"`
	Target     string `json:"target"`
	Matched    bool   `json:"matched"`
	Reason     string `json:"reason"`
}

// ExplainResult captures the complete evaluation trace from Policy #1 to final target.
type ExplainResult struct {
	FinalTarget       string           `json:"final_target"`
	MatchedPolicyID   string           `json:"matched_policy_id,omitempty"`
	MatchedPolicyName string           `json:"matched_policy_name,omitempty"`
	UsedDefault       bool             `json:"used_default"`
	Domain            string           `json:"domain,omitempty"`
	DomainSource      string           `json:"domain_source"`
	Steps             []PolicyEvalStep `json:"steps"`
}

type portRange struct {
	start uint16
	end   uint16
}

type suffixTrieNode struct {
	children map[string]*suffixTrieNode
	terminal string // original suffix when this node marks a complete suffix rule
}

type domainSuffixTrie struct {
	root *suffixTrieNode
}

func newDomainSuffixTrie(suffixes []string) *domainSuffixTrie {
	t := &domainSuffixTrie{root: &suffixTrieNode{}}
	for _, raw := range suffixes {
		s := normalizeHost(raw)
		s = strings.TrimPrefix(s, ".")
		if s == "" {
			continue
		}
		labels := strings.Split(s, ".")
		cur := t.root
		for i := len(labels) - 1; i >= 0; i-- {
			lbl := labels[i]
			if cur.children == nil {
				cur.children = make(map[string]*suffixTrieNode)
			}
			next, ok := cur.children[lbl]
			if !ok {
				next = &suffixTrieNode{}
				cur.children[lbl] = next
			}
			cur = next
		}
		cur.terminal = s
	}
	return t
}

func (t *domainSuffixTrie) Match(domain string) (string, bool) {
	if t == nil || t.root == nil || len(t.root.children) == 0 || domain == "" {
		return "", false
	}
	labels := strings.Split(domain, ".")
	cur := t.root
	matched := ""
	for i := len(labels) - 1; i >= 0; i-- {
		next, ok := cur.children[labels[i]]
		if !ok {
			break
		}
		cur = next
		if cur.terminal != "" {
			matched = cur.terminal
		}
	}
	return matched, matched != ""
}

type compiledPolicy struct {
	raw                config.Policy
	processes          []string
	includeDescendants bool
	exactDomains       map[string]bool
	suffixTrie         *domainSuffixTrie
	wildcards          []string
	cidrs              []netip.Prefix
	ports              []portRange
	protocols          map[string]bool
}

// Engine evaluates FlowMetadata against an immutable compiled slice of Policies.
type Engine struct {
	policies      []compiledPolicy
	defaultTarget string
}

// NewEngine compiles a list of Policies and a fallback target into an Engine.
func NewEngine(policies []config.Policy, defaultTarget string) (*Engine, error) {
	if defaultTarget == "" {
		defaultTarget = config.TargetDirect
	}
	compiled := make([]compiledPolicy, 0, len(policies))
	for _, p := range policies {
		cp := compiledPolicy{
			raw:                p,
			includeDescendants: p.Match.ShouldIncludeDescendants(),
		}
		for _, proc := range p.Match.Processes {
			trimmed := strings.TrimSpace(proc)
			if trimmed != "" {
				cp.processes = append(cp.processes, trimmed)
			}
		}
		if len(p.Match.Domains) > 0 {
			cp.exactDomains = make(map[string]bool, len(p.Match.Domains))
			for _, d := range p.Match.Domains {
				nd := normalizeHost(d)
				if nd != "" {
					cp.exactDomains[nd] = true
				}
			}
		}
		if len(p.Match.DomainSuffixes) > 0 {
			cp.suffixTrie = newDomainSuffixTrie(p.Match.DomainSuffixes)
		}
		for _, w := range p.Match.DomainWildcards {
			nw := normalizeHost(w)
			if nw != "" {
				cp.wildcards = append(cp.wildcards, nw)
			}
		}
		for _, c := range p.Match.CIDRs {
			pfx, err := netip.ParsePrefix(c)
			if err != nil {
				return nil, fmt.Errorf("policy %q invalid CIDR %q: %w", p.ID, c, err)
			}
			cp.cidrs = append(cp.cidrs, pfx)
		}
		for _, pr := range p.Match.Ports {
			start, end, err := config.ParsePortRange(pr)
			if err != nil {
				return nil, fmt.Errorf("policy %q invalid port %q: %w", p.ID, pr, err)
			}
			cp.ports = append(cp.ports, portRange{start: start, end: end})
		}
		if len(p.Match.Protocols) > 0 {
			cp.protocols = make(map[string]bool, len(p.Match.Protocols))
			for _, proto := range p.Match.Protocols {
				cp.protocols[strings.ToLower(strings.TrimSpace(proto))] = true
			}
		}
		compiled = append(compiled, cp)
	}
	return &Engine{
		policies:      compiled,
		defaultTarget: defaultTarget,
	}, nil
}

// Explain evaluates flow from Policy #1 through the matched policy (or default target)
// and returns the full human-readable & structured trace.
func (e *Engine) Explain(flow FlowMetadata) ExplainResult {
	domain := normalizeHost(flow.Domain)
	src := flow.DomainSource
	if src == "" {
		if domain != "" {
			src = DomainSourceRequest
		} else {
			src = DomainSourceNone
		}
	}
	proto := strings.ToLower(strings.TrimSpace(flow.Protocol))
	var destIP netip.Addr
	if flow.DestIP != "" {
		if parsed, err := netip.ParseAddr(flow.DestIP); err == nil {
			destIP = parsed.Unmap()
		}
	}

	res := ExplainResult{
		FinalTarget:  e.defaultTarget,
		UsedDefault:  true,
		Domain:       domain,
		DomainSource: src,
		Steps:        make([]PolicyEvalStep, 0, len(e.policies)),
	}

	for idx, cp := range e.policies {
		step := PolicyEvalStep{
			Index:      idx + 1,
			PolicyID:   cp.raw.ID,
			PolicyName: cp.raw.Name,
			Enabled:    cp.raw.Enabled,
			Target:     cp.raw.Target,
		}
		if !cp.raw.Enabled {
			step.Reason = "跳过：策略已禁用"
			res.Steps = append(res.Steps, step)
			continue
		}

		matched, reason := cp.eval(proto, domain, destIP, flow.DestPort, flow.Process)
		step.Matched = matched
		step.Reason = reason
		res.Steps = append(res.Steps, step)

		if matched {
			res.FinalTarget = cp.raw.Target
			res.MatchedPolicyID = cp.raw.ID
			res.MatchedPolicyName = cp.raw.Name
			res.UsedDefault = false
			return res
		}
	}

	return res
}

func (cp *compiledPolicy) eval(proto, domain string, destIP netip.Addr, port uint16, proc *platform.ProcessInfo) (bool, string) {
	var reasons []string

	// 1. Protocol dimension (if specified).
	if len(cp.protocols) > 0 {
		if !cp.protocols[proto] {
			return false, fmt.Sprintf("跳过：协议 %s 未命中规则", proto)
		}
		reasons = append(reasons, fmt.Sprintf("协议=%s", proto))
	}

	// 2. Port dimension (if specified).
	if len(cp.ports) > 0 {
		hitPort := false
		for _, r := range cp.ports {
			if port >= r.start && port <= r.end {
				hitPort = true
				break
			}
		}
		if !hitPort {
			return false, fmt.Sprintf("跳过：目标端口 %d 未命中端口规则", port)
		}
		reasons = append(reasons, fmt.Sprintf("端口=%d", port))
	}

	// 3. Process (+ optional ancestor tree) dimension (if specified).
	if len(cp.processes) > 0 {
		if proc == nil {
			return false, "跳过：当前流缺少进程归属信息"
		}
		procReason, ok := cp.matchProcess(proc)
		if !ok {
			return false, fmt.Sprintf("跳过：进程 %s (PID %d) 及祖先链未命中进程规则", procDisplayName(proc), proc.PID)
		}
		reasons = append(reasons, procReason)
	}

	// 4. Destination dimension (OR across Domains / DomainSuffixes / DomainWildcards / CIDRs if any specified).
	hasDestCriteria := len(cp.exactDomains) > 0 || cp.suffixTrie != nil || len(cp.wildcards) > 0 || len(cp.cidrs) > 0
	if hasDestCriteria {
		destReason, ok := cp.matchDestination(domain, destIP)
		if !ok {
			targetDesc := domain
			if targetDesc == "" && destIP.IsValid() {
				targetDesc = destIP.String()
			}
			return false, fmt.Sprintf("跳过：目标 %s 未命中域名/CIDR 规则", targetDesc)
		}
		reasons = append(reasons, destReason)
	}

	if len(reasons) == 0 {
		return true, "命中：通配策略"
	}
	return true, "命中：" + strings.Join(reasons, " 且 ")
}

func (cp *compiledPolicy) matchProcess(proc *platform.ProcessInfo) (string, bool) {
	for _, pat := range cp.processes {
		if matchProcessIdentity(pat, proc.Name, proc.BundleName, proc.Path) {
			return fmt.Sprintf("进程 %s (PID %d) 匹配 %q", procDisplayName(proc), proc.PID, pat), true
		}
	}
	if cp.includeDescendants {
		for _, anc := range proc.Ancestors {
			for _, pat := range cp.processes {
				if matchProcessIdentity(pat, anc.Name, anc.BundleName, anc.Path) {
					return fmt.Sprintf("祖先进程 %s (PID %d) -> 子进程 %s (PID %d) 匹配 %q",
						ancestorDisplayName(anc), anc.PID, procDisplayName(proc), proc.PID, pat), true
				}
			}
		}
	}
	return "", false
}

func matchProcessIdentity(pattern, name, bundle, fullPath string) bool {
	patLower := strings.ToLower(pattern)
	if name != "" && strings.ToLower(name) == patLower {
		return true
	}
	if bundle != "" && strings.ToLower(bundle) == patLower {
		return true
	}
	if fullPath != "" {
		pathLower := strings.ToLower(fullPath)
		if pathLower == patLower {
			return true
		}
		if strings.Contains(patLower, ".app") && strings.Contains(pathLower, "/"+patLower+"/") {
			return true
		}
		if ok, _ := path.Match(patLower, pathLower); ok {
			return true
		}
		if name != "" {
			if ok, _ := path.Match(patLower, strings.ToLower(name)); ok {
				return true
			}
		}
	}
	return false
}

func (cp *compiledPolicy) matchDestination(domain string, destIP netip.Addr) (string, bool) {
	if domain != "" {
		if cp.exactDomains[domain] {
			return fmt.Sprintf("精确域名 %s", domain), true
		}
		if sfx, ok := cp.suffixTrie.Match(domain); ok {
			return fmt.Sprintf("域名后缀 %s (%s)", sfx, domain), true
		}
		for _, w := range cp.wildcards {
			if matchDomainWildcard(w, domain) {
				return fmt.Sprintf("通配域名 %s (%s)", w, domain), true
			}
		}
	}
	if destIP.IsValid() {
		for _, pfx := range cp.cidrs {
			if pfx.Contains(destIP) {
				return fmt.Sprintf("CIDR %s (%s)", pfx.String(), destIP.String()), true
			}
		}
	}
	return "", false
}

func matchDomainWildcard(pattern, domain string) bool {
	if strings.HasPrefix(pattern, "*.") {
		sfx := strings.TrimPrefix(pattern, "*.")
		if domain == sfx || strings.HasSuffix(domain, "."+sfx) {
			return true
		}
	}
	ok, _ := path.Match(pattern, domain)
	return ok
}

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func procDisplayName(p *platform.ProcessInfo) string {
	if p.BundleName != "" {
		return p.BundleName + "/" + p.Name
	}
	if p.Name != "" {
		return p.Name
	}
	return p.Path
}

func ancestorDisplayName(a platform.AncestorInfo) string {
	if a.BundleName != "" {
		return a.BundleName
	}
	if a.Name != "" {
		return a.Name
	}
	return a.Path
}
