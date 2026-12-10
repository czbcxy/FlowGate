// Staged tunnel connectivity diagnostics (DiagnoseTunnel):
//   Stage 1: DNS 解析 (dns)
//   Stage 2: TCP 握手 (tcp)
//   Stage 3: TLS / 代理认证 (auth)
//   Stage 4: 出口连通 (egress)
package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/dialer"
)

const (
	StageStatusOK      = "ok"
	StageStatusFailed  = "failed"
	StageStatusSkipped = "skipped"
)

// DiagnosticStage represents one step in the 4-stage tunnel health check pipeline.
type DiagnosticStage struct {
	Key       string `json:"key"`    // "dns", "tcp", "auth", "egress"
	Name      string `json:"name"`   // "DNS 解析", "TCP 握手", "TLS/代理认证", "出口连通"
	Status    string `json:"status"` // "ok", "failed", "skipped"
	LatencyMS int64  `json:"latency_ms"`
	Detail    string `json:"detail"`
	Error     string `json:"error,omitempty"`
}

// DiagnosticReport is the structured result returned by DiagnoseTunnel.
type DiagnosticReport struct {
	TunnelID       string            `json:"tunnel_id"`
	TunnelName     string            `json:"tunnel_name,omitempty"`
	TunnelType     string            `json:"tunnel_type,omitempty"`
	ProbeTarget    string            `json:"probe_target"`
	Healthy        bool              `json:"healthy"`
	TotalLatencyMS int64             `json:"total_latency_ms"`
	Summary        string            `json:"summary"`
	Stages         []DiagnosticStage `json:"stages"`
}

// DiagnoseTunnel runs the 4-stage connectivity check against tunnelID using probeTarget
// (defaults to "1.1.1.1:443" when empty).
func DiagnoseTunnel(ctx context.Context, reg *dialer.Registry, tunnelID string, probeTarget string) DiagnosticReport {
	if probeTarget == "" {
		probeTarget = "1.1.1.1:443"
	}
	report := DiagnosticReport{
		TunnelID:    tunnelID,
		ProbeTarget: probeTarget,
	}

	probeAddr, err := dialer.ParseAddr(probeTarget)
	if err != nil {
		report.Summary = fmt.Sprintf("探测目标地址无效：%v", err)
		return report
	}

	targetDialer, ok := reg.Get(tunnelID)
	if !ok {
		report.Summary = fmt.Sprintf("未找到出口通道或通道组 %q", tunnelID)
		return report
	}

	spec, hasSpec := reg.TunnelSpec(tunnelID)
	if hasSpec {
		report.TunnelName = spec.Name
		report.TunnelType = spec.Type
	} else {
		report.TunnelName = tunnelID
		report.TunnelType = "group_or_builtin"
	}

	totalStart := time.Now()

	// Special handling for REJECT target.
	if tunnelID == config.TargetReject || (hasSpec && spec.Type == config.TunnelTypeReject) {
		report.Stages = []DiagnosticStage{
			{Key: "dns", Name: "DNS 解析", Status: StageStatusSkipped, Detail: "REJECT 拦截通道无需 DNS 解析"},
			{Key: "tcp", Name: "TCP 握手", Status: StageStatusSkipped, Detail: "REJECT 拦截通道主动断开连接"},
			{Key: "auth", Name: "TLS/代理认证", Status: StageStatusSkipped, Detail: "不适用"},
			{Key: "egress", Name: "出口连通", Status: StageStatusOK, Detail: "策略将立即拒绝并断开匹配连接"},
		}
		report.Healthy = true
		report.Summary = "REJECT 拦截通道配置正常"
		return report
	}

	// Determine the first hop address to test DNS + TCP handshake individually.
	firstHopAddrStr := ""
	if hasSpec {
		if spec.Type == config.TunnelTypeChain && len(spec.Chain) > 0 {
			if hopSpec, ok := reg.TunnelSpec(spec.Chain[0]); ok {
				firstHopAddrStr = hopSpec.Address
			}
		} else if spec.Address != "" {
			firstHopAddrStr = spec.Address
		}
	}

	// Stage 1: DNS 解析
	dnsHost := probeAddr.Host
	tcpCheckAddr := probeAddr
	if firstHopAddrStr != "" {
		if a, err := dialer.ParseAddr(firstHopAddrStr); err == nil {
			dnsHost = a.Host
			tcpCheckAddr = a
		}
	}
	stageDNS := DiagnosticStage{Key: "dns", Name: "DNS 解析"}
	s1Start := time.Now()
	if ip, err := netip.ParseAddr(dnsHost); err == nil {
		stageDNS.Status = StageStatusOK
		stageDNS.LatencyMS = time.Since(s1Start).Milliseconds()
		stageDNS.Detail = fmt.Sprintf("目标已是 IP 地址 %s，无需 DNS 查询", ip.String())
	} else {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, dnsHost)
		stageDNS.LatencyMS = time.Since(s1Start).Milliseconds()
		if err != nil || len(ips) == 0 {
			stageDNS.Status = StageStatusFailed
			stageDNS.Error = fmt.Sprintf("DNS 解析失败：无法解析主机 %s (%v)", dnsHost, err)
			stageDNS.Detail = stageDNS.Error
			report.Stages = []DiagnosticStage{
				stageDNS,
				{Key: "tcp", Name: "TCP 握手", Status: StageStatusSkipped, Detail: "前置 DNS 解析失败"},
				{Key: "auth", Name: "TLS/代理认证", Status: StageStatusSkipped, Detail: "前置步骤失败"},
				{Key: "egress", Name: "出口连通", Status: StageStatusSkipped, Detail: "前置步骤失败"},
			}
			report.TotalLatencyMS = time.Since(totalStart).Milliseconds()
			report.Summary = stageDNS.Error
			return report
		}
		stageDNS.Status = StageStatusOK
		stageDNS.Detail = fmt.Sprintf("已解析 %s -> %s", dnsHost, ips[0].IP.String())
	}

	// Stage 2: TCP 握手 (to first proxy hop, or directly to probeTarget for DIRECT)
	stageTCP := DiagnosticStage{Key: "tcp", Name: "TCP 握手"}
	s2Start := time.Now()
	tcpConn, err := reg.Direct().DialTCP(ctx, tcpCheckAddr)
	stageTCP.LatencyMS = time.Since(s2Start).Milliseconds()
	if err != nil {
		stageTCP.Status = StageStatusFailed
		stageTCP.Error = fmt.Sprintf("TCP 握手失败：无法连接 %s (%v)", tcpCheckAddr.String(), err)
		stageTCP.Detail = stageTCP.Error
		report.Stages = []DiagnosticStage{
			stageDNS,
			stageTCP,
			{Key: "auth", Name: "TLS/代理认证", Status: StageStatusSkipped, Detail: "前置 TCP 握手失败"},
			{Key: "egress", Name: "出口连通", Status: StageStatusSkipped, Detail: "前置步骤失败"},
		}
		report.TotalLatencyMS = time.Since(totalStart).Milliseconds()
		report.Summary = stageTCP.Error
		return report
	}
	_ = tcpConn.Close()
	stageTCP.Status = StageStatusOK
	stageTCP.Detail = fmt.Sprintf("成功建立到 %s 的 TCP 连接", tcpCheckAddr.String())

	// Stage 3 & Stage 4: TLS/代理认证 + 出口连通 (full tunnel DialTCP to probeAddr)
	stageAuth := DiagnosticStage{Key: "auth", Name: "TLS/代理认证"}
	stageEgress := DiagnosticStage{Key: "egress", Name: "出口连通"}

	s3Start := time.Now()
	conn, err := targetDialer.DialTCP(ctx, probeAddr)
	elapsed34 := time.Since(s3Start).Milliseconds()
	if err != nil {
		switch {
		case errors.Is(err, dialer.ErrAuthFailed):
			stageAuth.Status = StageStatusFailed
			stageAuth.LatencyMS = elapsed34
			stageAuth.Error = fmt.Sprintf("代理认证失败：%v", err)
			stageAuth.Detail = stageAuth.Error
			stageEgress.Status = StageStatusSkipped
			stageEgress.Detail = "前置代理认证失败"
			report.Summary = stageAuth.Error
		case strings.Contains(strings.ToLower(err.Error()), "tls"):
			stageAuth.Status = StageStatusFailed
			stageAuth.LatencyMS = elapsed34
			stageAuth.Error = fmt.Sprintf("TLS 握手失败：%v", err)
			stageAuth.Detail = stageAuth.Error
			stageEgress.Status = StageStatusSkipped
			stageEgress.Detail = "前置 TLS 握手失败"
			report.Summary = stageAuth.Error
		default:
			stageAuth.Status = StageStatusOK
			stageAuth.LatencyMS = elapsed34
			stageAuth.Detail = "代理协议握手阶段未报认证错误"
			stageEgress.Status = StageStatusFailed
			stageEgress.LatencyMS = elapsed34
			stageEgress.Error = fmt.Sprintf("出口连通失败：无法经通道访问 %s (%v)", probeAddr.String(), err)
			stageEgress.Detail = stageEgress.Error
			report.Summary = stageEgress.Error
		}
		report.Stages = []DiagnosticStage{stageDNS, stageTCP, stageAuth, stageEgress}
		report.TotalLatencyMS = time.Since(totalStart).Milliseconds()
		return report
	}
	_ = conn.Close()

	stageAuth.Status = StageStatusOK
	stageAuth.LatencyMS = elapsed34
	stageAuth.Detail = "代理协议与认证握手通过"
	stageEgress.Status = StageStatusOK
	stageEgress.LatencyMS = elapsed34
	stageEgress.Detail = fmt.Sprintf("成功通过通道连通目标 %s", probeAddr.String())

	report.Stages = []DiagnosticStage{stageDNS, stageTCP, stageAuth, stageEgress}
	report.Healthy = true
	report.TotalLatencyMS = time.Since(totalStart).Milliseconds()
	report.Summary = fmt.Sprintf("通道 %s 四级体检全部通过 (%dms)", report.TunnelName, report.TotalLatencyMS)
	return report
}
