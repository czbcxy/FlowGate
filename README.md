# FlowGate

**FlowGate** 是一款面向 macOS（14.0+）的洁净室原创**规则化 TCP/UDP 流向路由与实时流量诊断桌面应用**。项目采用 **Go 双挡路由核心（`flowgated`）+ SwiftUI 原生单窗口客户端（`FlowGate.app`）** 的全栈架构，100% 独立实现，零 GPL/AGPL 传染性依赖。

---

## 为什么选择 FlowGate（六大原创体验升级）

1. **订阅链接一键导入与主流协议洁净室直连**：
   粘贴远程订阅链接或节点分享文本、或点击「从文件导入」选择 `.yaml`/`.yml`/`.txt`/`.list` 配置文件，即可自动识别 **Base64 URI 列表**与 **YAML 配置文件（`proxies:`）**，自动解析 `subscription-userinfo` 流量统计与到期时间，以原生卡片呈现已用/总流量进度条、到期倒计时与节点总数，自动生成 `订阅优选 (<订阅名>)` 最低延迟通道组；同时提供「从本地代理端口导入」一键探测本机常见代理端口（`7890`/`7897`/`1080`/`10808` 等）并快速接入。
   核心洁净室原生支持 **Shadowsocks（AEAD：`aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`，TCP + UDP）**、**Trojan（TLS 1.3 + WebSocket + UDP）**、**VLESS（UUID 二进制头 + TLS / WebSocket）** 与 **VMess（AEAD `aes-128-gcm` / `chacha20-poly1305` + TLS / WebSocket）**，全部经由物理网卡 `SocketBinder` 防环路直连；遇到暂未内置的协议（如 `hysteria2`/`tuic`）会清晰标注原因而非崩溃或静默丢弃。
2. **祖先进程树匹配（Ancestor Process Tree）**：
   在 macOS 上通过内核 `libproc` 实时回溯 `pbi_ppid` 祖先链。只需选中 `iTerm.app`、`Terminal.app`、`Cursor.app` 或浏览器，勾选「同时匹配子进程（祖先树）」，即可自动覆盖终端派生的 `git`、`ssh`、`go`、`npm`、`python` 以及 Electron/Chromium 渲染进程，告别逐个手填子进程名的繁琐操作。
3. **「为什么走这条线」全链路决策解释（Explain）**：
   每一条活跃或历史连接、以及「连通性诊断 → 规则命中沙盒」都内置逐条策略评估轨迹（从策略 `#1` 到命中策略或兜底出口，完整呈现跳过原因、命中维度与 Fake-IP / TLS SNI / QUIC SNI / HTTP Host 域名来源）。
4. **四级通道健康体检（DiagnoseTunnel）**：
   内置 `DNS 解析 → TCP 握手 → TLS/代理认证 → 出口连通` 四级流水线体检，实时标注每阶段耗时与精确失败点，支持单通道一键体检与全通道并发批量测速。
5. **6 套原生一键场景策略模板**：
   开箱即用覆盖日常高频需求——**AI 工具分流**、**开发终端与 Git 走指定通道**、**指定 App 强制走公司通道**、**某 App 彻底拦截断网**、**内网与本地直连优先**、**仅浏览器走代理**，一键下发并热生效。
6. **现代单窗口 SwiftUI + 实时菜单栏**：
   采用原生 `NavigationSplitView` 六页导航（概览 / 订阅 / 流向策略 / 出口通道 / 连通性诊断 / 设置）+ 底部可展开 1Hz 实时流向时间线 + 实时刷新挡位与上下行速率的 `MenuBarExtra`，支持运行中 App 图标拾取、访达拖入 `.app` 建规、多跳串联链拖拽排序与通道组（Failover / Lowest-RTT / eTLD+1 一致性哈希）。

---

## 双挡架构原理

FlowGate 在统一核心引擎 `flowgated` 内提供两种可热切换的流量接管挡位：

| 挡位 | 模式标识 | 权限要求 | 工作原理 | 适用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **一挡：本地混合网关** | `local_gateway` | **零密码 / 普通用户态** | 在本地（默认 `127.0.0.1:7890`）提供 HTTP CONNECT + SOCKS5 混合监听，并可选一键接管 macOS 系统 HTTP/HTTPS/SOCKS 代理（退出或停机时自动原子恢复原配置）。 | 日常轻量分流、无需安装系统级守护进程。 |
| **二挡：TUN 全局接管** | `utun_tun` | 首次安装输一次管理员密码 | 通过 macOS `utun` 虚拟网卡 + gVisor 用户态 TCP/IP 协议栈透明接管 TCP/UDP 流量，结合 RFC 2544 Fake-IP（`198.18.0.0/15`）、只读 SNI/HTTP Host 嗅探、物理网卡 `IP_BOUND_IF` 绑定与自身 PID 熔断防环路。 | 透明覆盖不读取系统代理的终端 CLI、IDE、SSH 与 UDP 应用。 |

核心与界面通过本地 Unix Domain Socket NDJSON RPC 通信，支持状态查询、热重载配置、模板应用、订阅导入/刷新/删除、本地代理端口探测、规则沙盒 `Explain`、四级通道体检 `DiagnoseTunnel` / 批量并发测速 `diagnose_all`、1Hz 流量推送 `stream_traffic` 及单连接/全量断开控制。

---

## 权限与安全模型

- **默认免提权运行**：首次打开 `FlowGate.app` 默认运行在用户态 `local_gateway` 挡位，不请求管理员密码。
- **系统代理原子恢复**：启用系统代理接管前，FlowGate 会完整快照所有活跃网络服务原有的 HTTP/HTTPS/SOCKS 代理配置并持久化备份；在关闭开关、停止引擎、退出应用或异常崩溃后下次启动时自动原子恢复。
- **TUN 提权 Helper 最小权限隔离**：
  - 仅在用户主动启用 TUN 挡位时，通过系统管理员授权将内置 `flowgated` 安装至 `/Library/PrivilegedHelperTools/local.flowgate.daemon` 并注册 `LaunchDaemon`。
  - 控制通道 `/var/run/flowgate.sock` 强制 `0660` 权限，并在内核侧通过 macOS `LOCAL_PEERCRED` 校验对端 UID，拒绝其他本地用户进程接入。
- **配置合规**：仅采用自研声明式 JSON Schema v1.0（参见 `spec/flowgate-config.schema.json`），支持原生 JSON 导入导出。
- **断网自救兜底**：接管系统网络前自动快照代理/DNS/默认路由基线；App 内置「紧急恢复网络」按钮与可双击的 `network-emergency-restore.command` 脚本，即使完全断网也能一键还原（详见下节）。

---

## 网络故障自救（断网时怎么恢复）

FlowGate 的系统代理或 TUN 接管万一异常导致断网、App 无法正常工作时，有两种一键恢复方式：

- **App 内一键恢复**：`设置 → 网络故障自救 → 「紧急恢复网络」`，确认后以一次管理员授权执行恢复逻辑（与下方脚本完全相同）；执行期间 FlowGate 会随之退出，这是预期行为。
- **手动双击脚本**：打开访达进入 `~/Applications`，双击 `FlowGate-网络紧急恢复.command`（App 每次启动都会自动同步该脚本副本；仓库内源文件为 `scripts/network-emergency-restore.command`，也随打包放入 `FlowGate.app/Contents/Resources/`）。

脚本会做四件事，全程中文提示且幂等（可重复运行）：

1. 停止 FlowGate App / flowgated 残留进程（含 bootout 特权 Helper）；
2. 若存在接管前快照（`~/Library/Application Support/FlowGate/network-snapshot.json`），逐网络服务还原 HTTP/HTTPS/SOCKS 代理与 DNS；没有快照则保守兜底——仅关闭指向 `127.*`/`::1`/`localhost` 的本机代理，绝不误伤用户自有代理；
3. 按引擎路由状态文件（`flowgate-routes*.json`）逐条删除残留路由，并兜底清理 `0.0.0.0/1`、`128.0.0.0/1`、`::/1`、`8000::/1` 劫持项与残留 utun；
4. 执行 `dscacheutil -flushcache` 与 `killall -HUP mDNSResponder` 刷新 DNS 缓存。

完成后脚本会提示验证方式：`ping -c 3 223.5.5.5`（连通性）、`ping -c 3 www.baidu.com`（DNS 解析）、浏览器打开网页。脚本只依赖 macOS 自带工具（networksetup/route/plutil/launchctl，`plutil -extract` 需 macOS 12+），断网环境下可正常运行；部分步骤需要管理员权限（终端中输一次密码或 App 内弹窗授权）。改动面与快照格式详见 `docs/emergency-restore.md`。

---

## MCP 接入（AI 客户端直接控制）

`flowgate-mcp` 是一个独立的 MCP（Model Context Protocol）Server 二进制，通过 **stdio（JSON-RPC 2.0）** 与 AI 客户端通信，再桥接到 `flowgated` 的 Unix Socket RPC 控制面。纯手写协议实现，**零新增第三方依赖**；复用 socket `0660` + `LOCAL_PEERCRED` 同 UID 鉴权，无需额外认证层。所有写操作仅限配置级，不暴露任意命令执行。

### 构建

```bash
cd core && go build -o /usr/local/bin/flowgate-mcp ./cmd/flowgate-mcp
```

### 客户端配置示例

以 Claude Desktop（`claude_desktop_config.json`）为例，其他支持 stdio MCP 的工具（Cline 等）同理：

```json
{
  "mcpServers": {
    "flowgate": {
      "command": "/usr/local/bin/flowgate-mcp",
      "args": []
    }
  }
}
```

可选参数：`-socket <path>`（或环境变量 `FLOWGATE_MCP_SOCKET`）指定非默认 socket，例如 TUN 提权 Helper 模式的 `/var/run/flowgate.sock`。使用前请先启动 **FlowGate.app**（或手动运行 `flowgated`）；守护进程未运行时工具会返回「请先启动 FlowGate.app」的可操作中文错误。

### 可用 Tool 清单

| 类别 | Tool | 说明 |
| :--- | :--- | :--- |
| 只读 | `flowgate_get_status` | 引擎状态、当前挡位、流量速率与各项计数 |
| 只读 | `flowgate_list_policies` | 全部流向策略（按优先级排序）与默认出口 |
| 只读 | `flowgate_list_tunnels` | 出口通道与通道组（凭据字段自动脱敏） |
| 只读 | `flowgate_list_subscriptions` | 订阅列表：节点数、流量配额与到期时间 |
| 只读 | `flowgate_list_connections` | 近期接管连接快照（含命中策略与 Explain） |
| 只读 | `flowgate_explain` | 模拟一条流量的策略命中逐步解释 |
| 只读 | `flowgate_diagnose` | 单通道四级体检（DNS→TCP→认证→出口） |
| 只读 | `flowgate_probe_local_proxies` | 探测本机本地代理端口候选 |
| 写 | `flowgate_set_enabled` | 接管总开关启停（daemon 保持在线） |
| 写 | `flowgate_switch_mode` | 轻量挡 `local_gateway` ⇄ TUN 挡 `utun_tun` 切换 |
| 写 | `flowgate_set_default_target` | 设置默认出口 / 自动优选组 |
| 写 | `flowgate_upsert_policy` | 新增或修改策略（按 id，可 prepend 置顶） |
| 写 | `flowgate_delete_policy` | 删除策略 |
| 写 | `flowgate_import_subscription` | 订阅 URL / 节点文本一键导入 |
| 写 | `flowgate_refresh_subscription` | 按 ID 刷新远程订阅 |
| 写 | `flowgate_delete_subscription` | 删除订阅及其节点与优选组 |
| 写 | `flowgate_speedtest` | 批量触发全部/指定通道并发测速 |

> 危险操作（关停总开关、切出 TUN 挡、删除策略/订阅）均在各工具的 `description` 与 JSON Schema 中注明影响；调用前建议先读 `flowgate_get_status` 确认当前状态。

---

## 目录结构

```text
flowgate/
├── .github/workflows/
│   └── release.yml               # v* Tag 自动测试、打包 ZIP/DMG 与发布 GitHub Release
├── core/                         # Go 双挡核心引擎 (flowgated)、MCP Server (flowgate-mcp) 与 10 个自动化测试包
│   ├── cmd/flowgated/            # 守护进程入口
│   ├── cmd/flowgate-mcp/         # MCP stdio Server 入口（桥接 flowgated RPC）
│   └── internal/                 # config / policy / dialer / subscription / dns / platform / engine / rpc / mcp / compliance
├── macos/                        # SwiftPM 原生 macOS 工程 (Swift 6 / macOS 14.0+)
│   ├── Package.swift
│   ├── FlowGateCore/             # Unix Socket RPC 客户端、App 扫描器、系统代理恢复、Helper 管理、棱镜图标绘制
│   ├── FlowGateApp/              # SwiftUI 单窗口 6 页主界面（含订阅卡片与测速）、1Hz 实时流向时间线、实时 MenuBarExtra
│   ├── FlowGateTests/            # 跨语言 Go flowgated 真实 RPC 集成测试与单测
│   └── Resources/AppIcon.icns    # 原创几何分流棱镜应用图标
├── docs/
│   └── emergency-restore.md      # 系统状态改动面清单、基线快照格式与紧急恢复说明
├── scripts/
│   ├── generate-app-icon.swift   # 生成多分辨率 AppIcon.icns
│   ├── build-macos-app.sh        # 全栈 Release 编译、打包 FlowGate.app 与签名校验
│   ├── network-emergency-restore.command  # 断网自救：一键网络紧急恢复（可双击，随 App 打包）
│   └── test-network-emergency-restore.sh  # 恢复脚本的离线 mock 测试（语法/dry-run/快照还原/幂等）
└── spec/
    └── flowgate-config.schema.json
```

---

## 构建、测试与打包

### 环境要求

- macOS 14.0+（Apple Silicon 或 Intel）
- Go 1.24+
- Xcode / Swift 6.0+ 命令行工具

### 运行自动化测试

```bash
# 1. 运行 Go 核心 9 个测试包（含竞态检测、多协议加密环回与开源许可合规审计）
cd core && go test -race -count=1 ./... && go vet ./...

# 2. 运行 Swift 核心单测与跨语言 Go flowgated 真实 Unix Socket 集成测试
swift test --package-path macos
```

### 一键打包 `dist/FlowGate.app`

```bash
./scripts/build-macos-app.sh
```

脚本会自动完成：
1. 生成原创几何棱镜图标 `macos/Resources/AppIcon.icns`；
2. Release 编译 Go 核心 `dist/flowgated`（`-trimpath -ldflags="-s -w"`）；
3. Release 编译 SwiftUI 客户端 `FlowGateApp`；
4. 组装 `dist/FlowGate.app`（内含 `FlowGate`、`flowgated`、`AppIcon.icns` 与 `Info.plist`）；
5. 执行 `plutil -lint` 与 `codesign --verify --deep --strict` 校验。

### GitHub Actions 自动 Release

推送 `v*` 标签（例如 `git tag v0.2.0 && git push origin v0.2.0`）或在 Actions 页面手动触发 `Release macOS App` 工作流（`.github/workflows/release.yml`），将在 `macos-15` Runner 上自动执行全量 Go/Swift 测试、打包 `FlowGate-macOS-arm64.zip`、`FlowGate-macOS-arm64.dmg` 与 `SHA256SUMS.txt`，并自动发布 GitHub Release。

---

## 洁净室与开源许可声明

FlowGate 为 100% 洁净室原创实现，不含任何 GPL/AGPL 依赖。Go 核心所有直接与间接依赖均经过自动化合规测试（`core/internal/compliance`）校验，仅使用 OSI 宽松许可库（完整版权声明参见 `THIRD_PARTY_NOTICES.md`）：

- `gvisor.dev/gvisor`（Apache-2.0）
- `github.com/miekg/dns`（BSD-3-Clause）
- `github.com/gorilla/websocket`（BSD-2-Clause）
- `golang.org/x/crypto`、`golang.org/x/net`、`golang.org/x/sync`、`golang.org/x/sys`（BSD-3-Clause）
- `gopkg.in/yaml.v3`（MIT / Apache-2.0）
