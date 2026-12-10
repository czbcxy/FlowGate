# FlowGate Windows 兼容技术路线方案

> 状态：待老板拍板 · 本文仅做分析与设计，不含实现代码
> 基线：仓库 `github.com/czbcxy/FlowGate` 当前主干（Stage 1 内核 + Stage 2 macOS UI 已交付）

---

## 0. 现状盘点与结论摘要

### 0.1 现状

FlowGate 当前为「Go 双挡内核 + SwiftUI 原生客户端」架构：

- **`core/`（Go，约 1.7 万行）**：`flowgated` 守护进程，内部分包为 `config`（自研 JSON Schema v1.0）、`policy`（规则分流引擎）、`dialer`（洁净室 SS/Trojan/VLESS/VMess + 多跳链 + 通道组）、`subscription`（订阅中心）、`dns`（Fake-IP + 嗅探）、`engine`（挡位调度、gVisor TUN 栈、流量追踪）、`rpc`（NDJSON 控制面）、`platform`（OS 抽象层）、`compliance`（依赖白名单自动化测试）。
- **平台专属实现已集中在 `core/internal/platform/*_darwin.go` 与 `core/internal/rpc/peer_darwin.go`**，且 `platform/types.go` 已定义好三个 OS 中立接口（`TunDevice` / `ProcessLookup` / `SocketBinder`），`stub_other.go` 里甚至预写了 Windows 方向的 TODO 注释。这是本项目做 Windows 兼容最有利的资产：**内核不需要重构，只需要补实现**。
- **`macos/`（SwiftPM，约 9.7 千行）**：SwiftUI 单窗口六页 UI + MenuBarExtra、Unix Socket RPC 客户端、系统代理管理（`networksetup`）、特权 Helper 管理（`osascript` + LaunchDaemon）、App 扫描器。**不可移植，Windows 端 UI 必须新建**。
- **合规红线**：依赖仅限 Apache-2.0 / BSD / MIT 白名单（`compliance_test.go` 自动化拦截 sing-box / mihomo / sing-tun / clash / v2ray / xray 等模块名并逐模块审计 LICENSE 文件）。

### 0.2 结论摘要（一页版）

- **推荐路线 A：共享 Go 内核 + Windows 原生 UI（WinUI 3），经 Named Pipe 复用现有 NDJSON RPC 协议。** 理由：内核抽象层已就位，Windows 适配面集中在 4 个 `*_windows.go` 文件 + 1 个 RPC 传输抽象；路线 B（Tauri/Flutter）要么抛弃已交付且已测试的 SwiftUI 客户端重写 Mac 端，要么双端仍维护两套 UI，两头都不划算。
- **工作量粗估**（人周量级，仅供决策参考）：内核 Windows 适配 4–6 周；WinUI 3 客户端 8–12 周（对照 9.7k 行 SwiftUI 的功能密度）；TUN 挡位含权限模型 3–4 周；打包/签名/CI 2–3 周。路线 B 需在此基础上再加 Mac 端 UI 重写 8+ 周。
- **关键技术风险**：① wintun 驱动分发与签名链；② Windows 系统代理是「每用户全局」而非 macOS 的「每网络服务」，原子恢复语义需重新设计；③ 进程反查对受保护进程/UWP 的覆盖盲区；④ 权限模型从「LaunchDaemon + LOCAL_PEERCRED」映射为「Windows 服务 + Named Pipe DACL + 客户端 SID 校验」，需一次 UAC。
- **里程碑**：M1 内核编译打通+本地网关挡 → M2 进程反查+订阅/分流全量对齐 → M3 WinUI 3 客户端+系统代理 → M4 wintun TUN 挡+Windows 服务权限模型 → M5 打包签名与双端 CI。
- **合规**：新增依赖仅两个候选——`github.com/Microsoft/go-winio`（MIT，Named Pipe）与 `golang.zx2c4.com/wintun`（MIT，可选，亦可纯 syscall 绑 `wintun.dll` 零新依赖）；两者均需登记 `THIRD_PARTY_NOTICES.md` 并扩展 `dependencyAllowlist`。

---

## 1. UI 路线对比与推荐

Windows 端 UI 的两条候选路线，前提是**内核（`flowgated`）两端共享**、**NDJSON RPC 协议不变**——这是两条路线共同的基础，差异只在 UI 层。

### 路线 A：共享 Go 内核 + Windows 原生 UI（WinUI 3 / WPF）

**形态**：新增 `windows/` 目录，与 `macos/` 平级。Windows 客户端用 C# + WinUI 3（Windows App SDK）实现与 Mac 端功能对等的六页主窗口 + 系统托盘图标，通过 **Named Pipe** 连接内核（`\\.\pipe\FlowGate-<SID>`），NDJSON 协议逐字复用。

| 维度 | 评估 |
| :--- | :--- |
| 工作量 | **中**。C# 写 Named Pipe NDJSON 客户端约等于重写 `FlowGateRPCClient.swift`（800 行）；UI 对照 SwiftUI 六页重写（6.5k 行量级的功能密度，XAML 通常更啰嗦）；系统代理/服务管理等平台组件各一份。 |
| 两端体验 | **最优解**。Mac 保持 SwiftUI 原生体验不动；Windows 用 Fluent Design + 原生托盘/通知，符合 Windows 用户习惯，性能与系统集成（深色模式、高 DPI、辅助功能）均为原生级。 |
| 长期维护 | 两套 UI 代码库，但**业务逻辑全在 Go 内核与 RPC 协议里**，UI 只是壳。协议已有跨语言测试先例（Swift↔Go），新增 C#↔Go 契约测试成本可控。功能演进时两端 UI 各改一遍，但改动是机械的 ViewModel/视图同步。 |
| 合规 | WinUI 3 / .NET 运行时为 Microsoft 专有 EULA + MIT 混合，属 OS 供应商 SDK（与 Mac 端用 Apple SDK/SwiftUI 同性质），不触碰 GPL 红线。 |

**WinUI 3 vs WPF 的子选择**：推荐 **WinUI 3**。WPF 托盘集成更省事（Hardcodet.NotifyIcon），但 WPF 已处维护模式，WinUI 3 是微软现役桌面栈，视觉与 Mac 端「现代单窗口」定位更匹配；托盘缺口可用社区免提权的 NotifyIcon 方案或 Windows App SDK 新 API 补齐。

### 路线 B：跨平台 UI 壳（Tauri / Flutter）

**形态**：用 Tauri（Rust + WebView）或 Flutter（Dart）写一套 UI，Mac、Windows 两端共用，Go 内核作为 sidecar 进程，仍走本机 IPC。

| 维度 | 评估 |
| :--- | :--- |
| 工作量 | **高且含隐性重写**。要么保留 SwiftUI 客户端（则 B 路线名存实亡，变成「Mac 用 A、Win 用 B」，比纯 A 还多维护一套技术栈）；要么把 Mac 端也迁到跨平台壳——等于**废弃已交付、已测试的 9.7k 行 SwiftUI 代码全部重写**。无论哪种，总工作量都严格大于路线 A。 |
| 两端体验 | **次优**。Tauri 在 Windows 走 WebView2、macOS 走 WKWebView，渲染差异客观存在；Flutter 自绘一致性好但桌面端的平台集成（托盘、系统代理设置、服务管理）仍需写平台通道，省不掉平台代码。内存占用与启动速度均逊于两端原生。 |
| 长期维护 | 一套 UI 代码是真实红利，但引入第二条工具链（Rust 或 Dart）、新的第三方依赖面（npm/Cargo crates 需逐条过白名单审计）、以及 WebView 供应链风险。对 2C 工具的「原生感」诉求是减分项。 |
| 合规 | Tauri（MIT/Apache-2.0）、Flutter（BSD-3-Clause）本体合规，但其生态依赖树庞大，审计成本显著高于 C#/.NET 的官方 SDK 路径。 |

### 推荐与理由

**推荐路线 A（共享内核 + WinUI 3 原生 UI）**，理由四条：

1. **资产保全**：SwiftUI 客户端是已交付、已测试、已完成合规审查的成果，路线 B 让它变沉没成本；路线 A 是纯增量。
2. **协议红利**：NDJSON RPC 是语言中立协议，Mac 端已证明「UI 语言 ≠ 内核语言」的跨语言集成可行（`CrossLanguageRPCIntegrationTests`），Windows 端只是再实现一个传输端点（Named Pipe 替代 Unix Socket），协议层零改动。
3. **体验上限**：网络工具类应用的核心 UI 价值在实时性（1Hz 流量推送、菜单栏/托盘速率显示）与系统集成（系统代理、开机自启、权限弹窗），两端都用原生栈上限最高。
4. **维护成本可控**：分叉的只是「视图层」，策略引擎、订阅解析、诊断、Explain 全在内核共享；真正的重复劳动远小于表面看到的「两套 UI」。

**何时回头选 B**：若团队未来还要支持 Linux，或 UI 迭代速度成为瓶颈、且能接受 Web 风 UI，届时再评估 Flutter（Tauri 的 Rust 工具链与 WebView 供应链对本项目偏重）。当前双端目标下，A 占优。

---

## 2. 内核侧 Windows 等价物清单

下表逐条列出 macOS 专属机制及其 Windows 等价物。所有条目均落在现有 `platform` / `rpc` 接口边界内。

### 2.1 虚拟网卡：utun → wintun

| 项 | macOS 现状 | Windows 等价物 |
| :--- | :--- | :--- |
| 设备 | `PF_SYSTEM/SYSPROTO_CONTROL` + `com.apple.net.utun_control` 内核控制 socket | **wintun 驱动**（`wintun.dll` 用户态 API，`WintunCreateAdapter` / `WintunAllocateSendPacket` / `WintunReceivePacket` 环形缓冲区） |
| 许可 | — | **MIT**，白名单内。建议纯 syscall 动态绑定 `wintun.dll` 零新增 Go 依赖；或用 `golang.zx2c4.com/wintun`（MIT）需加白名单 |
| 数据平面 | 读剥 4 字节 BSD AF 头、写加头 | wintun 直接收发 L3 IP 包，**无头部**——正好满足 `TunDevice.ReadPacket/WritePacket` 的既有契约（"without OS family prefix"），`engine/tun_stack.go` 的 gVisor 挂载逻辑**零改动** |
| 接口配置 | `ifconfig inet/inet6` + `route add` | `netsh interface ipv4/ipv6 set address`，或 IP Helper API（`CreateUnicastIpAddressEntry`）；MTU 用 `SetIpInterfaceEntry` |
| 路由接管 | split-mask `0.0.0.0/1` + `128.0.0.0/1` 接口路由 | **同样手法**：`CreateIpForwardEntry2`（MIB_IPFORWARD_ROW2）或 `route add`，把两条 /1 指向 wintun 接口并设低 metric；绕过前缀指向物理网关，语义完全同构 |
| 崩溃恢复 | `routeStateFile` 持久化已装路由，重启清理 | 机制直接照搬；额外需处理**适配器残留**——wintun adapter 是持久化对象，进程被杀后 adapter 可能泄漏，启动时应枚举并按名/GUID 清理 |
| 名称约束 | `utunN` | 固定别名（如 `FlowGate`），`TunConfig.InterfaceName` 校验逻辑按平台放宽 |

### 2.2 进程→连接反查：pcblist_n → IP Helper API

| 项 | macOS 现状 | Windows 等价物 |
| :--- | :--- | :--- |
| socket→PID | `sysctlbyname("net.inet.tcp/udp.pcblist_n")` 解析 XNU xinpgen/xinpcb_n/xsocket_n | **`GetExtendedTcpTable`（`TCP_TABLE_OWNER_PID_ALL`）+ `GetExtendedUdpTable`（`UDP_TABLE_OWNER_PID`）**，iphlpapi.dll，经 `x/sys/windows`（已在白名单）调用；返回的 `MIB_TCPROW_OWNER_PID` / `MIB_UDPROW_OWNER_PID` 直接含 PID，比 macOS 的 PCB 解析**更简单更稳定**（文档化 API，无 ABI 漂移风险） |
| TCP6/UDP6 | `inp_vflag` 区分 | `AF_INET6` 表参数 + `MIB_TCP6ROW_OWNER_PID` / `MIB_UDP6ROW_OWNER_PID` |
| PID→进程信息 | `proc_pidpath()` + `proc_pidinfo(PROC_PIDTBSDINFO)` | `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW` 取 exe 路径；`GetProcessTimes` 取启动时间（对应 `StartTimeSec/Usec` 缓存键）；进程名用 `CreateToolhelp32Snapshot` 或路径 basename |
| 祖先链 | 沿 `pbi_ppid` 回溯（深度 16） | 沿 `PROCESSENTRY32.th32ParentProcessID` 回溯，同深度上限；注意 Windows PID 复用快，祖先链快照建议用 Toolhelp 单次快照内查表而非逐次 OpenProcess |
| BundleName | `.app` bundle 名提取 | 无对应物：映射为 **exe 文件名**或 UWP/MSIX 的 Package Family Name（可识别商店应用）；策略匹配函数 `matchProcessIdentity` 的 `bundle` 参数在 Windows 用 exe 名兜底 |
| 缓存策略 | 5ms singleflight 快照 + (pid,starttime) LRU | 同构照搬：表快照 TTL + LRU 设计原样适用，甚至更快（一次 API 调用 vs sysctl 二进制解析） |
| ABI 自检 | `VerifyProcessLookupABI` 回环 socket 反查自身 PID | 同名函数保留——Windows 版本同样用回环 TCP 自连自检，验证 IPHlpAPI 表项能回收自身 PID（防杀软/过滤驱动干扰导致静默失效） |
| 盲区 | — | 受保护进程（PPL）/部分 UWP 进程 `OpenProcess` 会失败 → 降级为 Toolhelp 快照里的 exe 名，与 macOS 端 `proc_pidpath` 失败的 fallback 路径同构 |

### 2.3 系统代理：networksetup → WinINet 注册表

| 项 | macOS 现状 | Windows 等价物 |
| :--- | :--- | :--- |
| 设置入口 | `networksetup -setwebproxy/-setsecurewebproxy/-setsocksfirewallproxy`，**每网络服务** | `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` 下 `ProxyEnable`/`ProxyServer`/`ProxyOverride` + `InternetSetOptionW(INTERNET_OPTION_SETTINGS_CHANGED)` + `INTERNET_OPTION_REFRESH` 广播生效，**每用户全局** |
| 颗粒度差异 | 可逐个服务（Wi-Fi/以太网）独立备份恢复 | Windows 只有一份用户级配置 → 备份对象从 `[]ServiceProxySnapshot` 简化为单条 `{enable, server, override}`，恢复语义不变（快照→应用→停止/崩溃恢复时原子还原）；对应持久化文件放 `%APPDATA%\FlowGate\system-proxy-backup.json` |
| bypass | `networksetup -setproxybypassdomains` | `ProxyOverride` 分号分隔列表（支持 `*.contoso.com`、`<local>` 语法），映射到配置的 `bypass_domains` |
| SOCKS | 独立 `-getsocksfirewallproxy` | Windows 系统代理只有单一 `ProxyServer`（可用 `socks=host:port` 前缀语法指定 SOCKS），HTTP/HTTPS/SOCKS 三合一是 Windows 与 macOS 的语义差异，UI 文案需注明 |
| 不涉及 | — | WinHTTP（`netsh winhttp`）是独立配置，与 Mac 端一致不进 scope；PAC/WPAD 原样保留到快照 |

**位置注意**：Mac 端把系统代理逻辑放在 UI 层（`SystemProxyManager.swift`），内核只做监听端口。Windows 端保持同构——`SystemProxyManager` 的 C# 版本进 Windows UI 层，内核不感知，保持「内核纯网络、UI 管系统配置」的边界。

### 2.4 物理网卡防环回绑定：IP_BOUND_IF → IP_UNICAST_IF

| 项 | macOS 现状 | Windows 等价物 |
| :--- | :--- | :--- |
| 绑定 socket 到物理口 | `IP_BOUND_IF` / `IPV6_BOUND_IF`（`net.Dialer.Control` 回调，经 `SocketBinder.BindControl`） | **`IP_UNICAST_IF` / `IPV6_UNICAST_IF`**（`IPPROTO_IP`/`IPPROTO_IPV6`，传接口 index）；同样挂在 `BindControl` 回调里，接口契约不变 |
| 主接口跟踪 | `AF_ROUTE` raw socket 监听 `RTM_*` 事件 + `route -n get default` | **`NotifyRouteChange2` / `NotifyIpInterfaceChange`**（IPHlpAPI 回调式 API，比 AF_ROUTE 更直接）；初始探测用 `GetBestRoute2` 或解析 `GetIpForwardTable2` 默认路由；取消用 `CancelMibChangeNotify2` |
| 虚拟接口过滤 | 名称前缀黑名单（utun/lo/awdl/bridge…） | 改用**接口类型 + 别名**过滤：`IfType`（`IF_TYPE_SOFTWARE_LOOPBACK`=24、`IF_TYPE_TUNNEL`=131）+ 排除自身 wintun 适配器的 LUID/别名；比名称前缀更可靠 |
| 自身 PID 熔断 | `IsSelfPID` + TUN 内连接反查 | 同构：Windows 下 flowgated 自身出向 socket ① 被 `IP_UNICAST_IF` 钉在物理口不回流 TUN，② 万一回流，TUN 内反查 4-tuple → 自己 PID → 熔断 RST。双保险语义完整保留 |

### 2.5 权限模型：免 root 轻量挡 + LaunchDaemon 提权挡 → Windows 形态

| 项 | macOS 现状 | Windows 等价物 |
| :--- | :--- | :--- |
| 一挡（轻量） | UI 直接 spawn 用户态 `flowgated` 子进程，零密码 | **完全同构**：UI spawn `flowgated.exe` 子进程，`local_gateway` 纯用户态，零 UAC。**体验完全对等** |
| 二挡（提权） | 一次性 `osascript ... with administrator privileges` 安装 `flowgated` 至 `/Library/PrivilegedHelperTools` + 注册 LaunchDaemon（常驻 root） | **Windows 服务（SCM）**：一次性 UAC 授权后 `CreateService` 注册 `FlowGateDaemon` 服务（LocalSystem 或服务账户+必要特权），二进制放 `Program Files\FlowGate\flowgated.exe`。形态与「Privileged Helper + LaunchDaemon」一一对应，包括 KeepAlive→`SERVICE_FAILURE_ACTIONS` 重启策略 |
| 提权 UI | osascript 弹系统密码框 | UAC 同意框（通过提权子进程 `ShellExecute runas` 或小号提权安装器），体验对等为「首次启用 TUN 输一次管理员授权」 |
| 完整性校验 | Bundle 限定路径 + Info.plist `FlowGateDaemonSHA256` 钉住 + `codesign --verify --strict` | Authenticode：`SignTool`/WinVerifyTrust 校验签名 + 同样 SHA-256 钉住 + 安装目录限定校验。建议 Release 构建沿用「仅允许安装包内捆绑二进制」策略 |
| 降配可选 | — | 备选轻量形态：不装常驻服务，每次启用 TUN 时 UAC 拉起一个提权 `flowgated`（Windows 11 24H2 自带 `sudo` 或 `runas`）。优点是零常驻组件；缺点是每次切挡弹 UAC。推荐主推服务形态，此项做 fallback |

### 2.6 RPC 通道：0660 unix socket + LOCAL_PEERCRED → Named Pipe + SID 校验

| 项 | macOS 现状 | Windows 等价物 |
| :--- | :--- | :--- |
| 传输 | `net.Listen("unix", /tmp/flowgate-<uid>.sock)` | **Named Pipe** `\\.\pipe\FlowGate-<UserSID>`（每用户管道名内嵌 SID，天然隔离多用户）。Go 端用 `github.com/Microsoft/go-winio`（MIT，微软官方，需加白名单）`winio.ListenPipe`；**NDJSON 协议字节级不变** |
| 0660 文件权限 | `chmod 0660` + socket dir `0750` | 建管道时传 `SECURITY_DESCRIPTOR`（SDDL），例如 `D:P(A;;GA;;;OW)(A;;GA;;;SY)`（仅 Owner/当前用户 + SYSTEM 全权限），等价 0660 的「仅属主可读写」语义 |
| getpeereid 对端鉴权 | `LOCAL_PEERCRED` 拿对端 xucred，校验同 UID/root/`FLOWGATE_RPC_ALLOWED_UID` | `GetNamedPipeClientProcessId` 拿对端 PID → `OpenProcess` → `OpenProcessToken` → `GetTokenInformation(TokenUser)` 取**客户端用户 SID**；校验规则同构：同 SID 放行、SYSTEM 放行、服务模式时按环境变量 `FLOWGATE_RPC_ALLOWED_SID` 白名单桌面用户（对应 `FLOWGATE_RPC_ALLOWED_UID`） |
| 服务端 peer 校验时机 | accept 后首包前 | 同样 `verifyPeerAuth(conn)` 挂载点，函数签名不变 |
| 防劫持 | socket 路径 mkdir `0750` + 先 `os.Remove` 再 bind | Named Pipe 全局命名空间有 squatting 风险 → 缓解：① 管道名含不可猜的用户 SID；② 创建时带受限 DACL 的首个实例获胜，攻击者占名后 DACL 不满足会被客户端侧校验拒绝；③ 客户端可加服务端可执行路径/签名校验（对应 Mac 端的二进制钉住） |
| 客户端 | Swift `AF_UNIX` socket | C# `NamedPipeClientStream`（BCL 内置，零依赖）读行；`stream_traffic` 1Hz 推送协议不变 |
| 抽象点 | `net.Listen("unix")` + chmod/chown 散落在 `rpc/server.go` | 需抽 `listenEndpoint` 平台函数（见 §3）；`socket_path` 配置字段语义化为「unix 路径或 pipe 名」，`socket_mode` "0660" 在 Windows 映射为 SDDL 模板 |

### 2.7 其余散点

| 项 | macOS | Windows |
| :--- | :--- | :--- |
| 配置文件 0600 | `~/Library/Application Support/FlowGate/config.json` posix 0600 | `%APPDATA%\FlowGate\config.json` + 目录 DACL 限当前用户；可选 DPAPI 加密节点凭据字段（增强项） |
| 信号/服务控制 | SIGINT/SIGTERM | 控制台事件 `SetConsoleCtrlHandler`（CTRL_CLOSE/SHUTDOWN）+ 服务模式走 `SERVICE_CONTROL_STOP` |
| App 扫描器 | `InstalledAppScanner` 扫 `.app` bundle | 扫运行进程 exe 名 + Start Menu `.lnk` + 注册表 Uninstall 键；规则编辑器的「App 拾取」改拾取 exe |
| 菜单栏 | `MenuBarExtra` | `NotifyIcon` 系统托盘，功能等价（挡位显示、速率、快捷开关） |
| 开机自启 | LaunchDaemon（服务挡）/ LoginItem（如需） | 服务挡天然常驻；用户态自启用 `Run` 注册表键或 StartupApproved |

---

## 3. 跨平台接口层设计

### 3.1 已有基础（不需要重构的部分）

`platform/types.go` 已经定义了全部三个抽象，`stub_other.go` 已用 `//go:build !darwin` 兜住非 Mac 编译：

```text
TunDevice      — ReadPacket/WritePacket/ConfigureRoutes/CleanupRoutes（契约已写明"无 OS family 前缀"，wintun 天然满足）
ProcessLookup  — LookupByEndpoint / LookupByPID
SocketBinder   — BindControl / PrimaryInterface / IsSelfPID
```

`engine`、`policy`、`dialer`、`dns`、`subscription`、`config` 全部是平台中立代码，gVisor 是纯 Go 可移植栈。**结论：继续走「interface + `*_darwin.go` / `*_windows.go` 文件级 build tag」路线**，这是仓库既有惯例（`binder_darwin.go` / `peer_darwin.go` / `peer_other.go`），不要引入运行时工厂或 cgo 分支。

### 3.2 需要新增/调整的抽象点

| # | 位置 | 现状问题 | 设计 |
| :--- | :--- | :--- | :--- |
| 1 | `platform/` | 新增 3 个文件即可 | `tun_windows.go`（wintun 绑定 + `CreateIpForwardEntry2` 路由 + adapter 残留清理）、`binder_windows.go`（`IP_UNICAST_IF` + `NotifyRouteChange2`）、`proc_windows.go`（IPHlpAPI 表 + Toolhelp 祖先链 + LRU/快照照搬）。`stub_other.go` 的 build tag 收紧为 `!darwin && !windows`，Windows stub 被真实现替换。`ExtractAppBundleName` 这类 Mac 语义函数移入 `*_darwin.go` 或加 windows 版返回 exe 名 |
| 2 | `rpc/server.go` | `net.Listen("unix")`、`chmod`、`chown`、socket 路径长度校验硬编码 unix 语义 | 抽 `listenEndpoint(path string, mode string) (net.Listener, error)` 与 `cleanupEndpoint()` 进 `listener_darwin.go` / `listener_windows.go`；`Server` 结构其余部分（accept 循环、dispatch、stream_traffic）**完全不动**。`verifyPeerAuth` 已有 `peer_darwin.go`/`peer_other.go` 分文件，新增 `peer_windows.go` 实现 SID 校验。`Client.Dial` 同样按平台分文件（windows 走 `winio.DialPipe`） |
| 3 | `config/` | `DefaultUserSocketPath` 返回 unix 路径 | 按平台分文件：`socket_darwin.go` 现状不变，`socket_windows.go` 返回 `\\.\pipe\FlowGate-<SID>`。`socket_mode` 校验保留字符串 schema，Windows 侧把 `0660` 语义化解释为默认受限 SDDL（保持 schema v1.0 不变，避免双端配置不兼容） |
| 4 | `cmd/flowgated/main.go` | `signal.Notify(SIGINT/SIGTERM)` | signal 集合按平台分文件；Windows 服务模式增加 `svc.Run` 入口（`-service` flag 或按 SCM 探测），服务模式生命周期与 RPC `shutdown` 命令语义对齐 |
| 5 | UI 层 | `SystemProxyManager` / `PrivilegedHelperManager` / `FlowGateDaemonManager` / `InstalledAppScanner` / `FlowGateRPCClient` 全 Swift | Windows 侧 `windows/FlowGateCore/`（C#）实现同名组件：`SystemProxyManager`（注册表+WinINet 刷新）、`DaemonManager`（spawn `flowgated.exe`）、`ServiceManager`（SCM 安装/卸载/状态）、`RpcClient`（NamedPipeClientStream NDJSON）、`InstalledAppScanner`（进程/快捷方式/卸载键）。组件边界 1:1 对照，降低双端维护的心智差 |
| 6 | schema | `engine.mode` enum 为 `local_gateway` / `utun_tun` | **不改 schema**。`utun_tun` 在 Windows 语义化为「TUN 全局接管挡」（内部映射 wintun），保持两端配置文件互通；如未来需要可在 v1.1 引入中性命名，但初版不动 |

### 3.3 依赖与构建

- **Go 新增依赖候选**（均需走 `dependencyAllowlist` 登记 + `THIRD_PARTY_NOTICES.md` + LICENSE 审计三件套）：
  - `github.com/Microsoft/go-winio`（MIT）— Named Pipe server/client。必需，标准库 `net` 不支持 Windows pipe。
  - `golang.zx2c4.com/wintun`（MIT）— 可选。若自研 `wintun.dll` syscall 绑定（约 300 行）则零新增；建议先用库省时间，合规上无碍。
  - `x/sys/windows` 已在依赖中（`x/sys` 模块内），零成本覆盖 IPHlpAPI/注册表/Toolhelp。
- **CGO**：macOS 端 `proc_darwin.go` 用了 cgo（`libproc.h`）；Windows 侧 IPHlpAPI 全部经 `x/sys/windows` 纯 syscall，**可以 CGO_ENABLED=0**，反而比 Mac 端更干净。
- **构建**：`GOOS=windows go build ./core/...` 需进 CI（见 §4 M5）；`go vet` + `go test` 的平台无关包（policy/dialer/config/dns/subscription/compliance）在 windows runner 上直接可跑。

---

## 4. 分阶段交付里程碑与验收标准

对齐 Mac 端四大能力域：**代理通道**（SS/Trojan/VLESS/VMess + 通道组）、**规则分流**（policy 引擎 + 进程匹配 + Explain）、**订阅中心**、**TUN 接管**。建议 5 个里程碑，每段独立可演示。

### M1 — Windows 内核编译打通 + 一挡本地网关骨架

**交付**：`GOOS=windows go build` 全量通过；`flowgated.exe` 能以 `local_gateway` 启动；Named Pipe RPC 替代 unix socket；`status`/`reload_config`/`shutdown` 等基础方法可用。

**验收**：
- `core && go test ./...` 中全部平台无关测试在 Windows runner 通过（合规测试扩展覆盖新增模块）。
- Windows 上手动验证：`curl --proxy http://127.0.0.1:7890` 经混合网关出网；Named Pipe 用受限 DACL 创建，非属主用户连接被拒。
- `socket_path`/`socket_mode` 旧配置在 Windows 不报 schema 错。

### M2 — 进程反查 + 规则分流/订阅全量对齐（一挡完整功能）

**交付**：`proc_windows.go`（IPHlpAPI 反查 + Toolhelp 祖先链 + ABI 自检）；`binder_windows.go`（`IP_UNICAST_IF` + `NotifyRouteChange2`）；代理通道、规则分流、订阅中心三大能力域在 Windows 一挡下全可用。

**验收**：
- 按进程名/祖先链建策略命中（如「powershell.exe 及其子进程走 X 通道」），与 Mac 端同策略同行为。
- 协议 golden test 在 Windows 通过；SS/Trojan/VLESS/VMess 真链路连通。
- 订阅导入/刷新/删除/流量卡片数据与 Mac 端一致；`explain` 输出决策轨迹完整。
- `VerifyProcessLookupABI` 自检通过；关掉物理网卡切换（Wi-Fi↔有线）后 binder 主接口跟踪正确。

### M3 — WinUI 3 客户端 + 系统代理接管

**交付**：`windows/` 工程骨架，六页窗口 + 托盘图标对照 Mac 端；C# `RpcClient`/`DaemonManager`/`SystemProxyManager`/`ServiceManager`；系统代理快照-应用-原子恢复。

**验收**：
- 功能页面与 Mac 端逐页对等（概览/订阅/流向策略/出口通道/连通性诊断/设置 + 1Hz 流向时间线 + 托盘速率）。
- 开关系统代理：注册表快照备份 → 应用 → 关挡/退出/崩溃重启后原配置原子恢复（复现 Mac 端 `SystemProxyManager` 全部语义，含多用户 PAC/override 保留）。
- 跨语言契约测试：C# client ↔ `flowgated.exe` 全方法 round-trip（对应 `CrossLanguageRPCIntegrationTests`）。
- 全程零 UAC（一挡全功能免提权，与 Mac 体验对等）。

### M4 — TUN 接管 + Windows 服务权限模型

**交付**：`tun_windows.go`（wintun + split-mask 路由 + adapter 残留清理 + 路由状态文件崩溃恢复）；`flowgated` Windows 服务形态 + UAC 一次性安装/卸载 + Named Pipe `FLOWGATE_RPC_ALLOWED_SID` 鉴权；二挡 Fake-IP/DNS 拦截/SNI 嗅探/自 PID 熔断全通。

**验收**：
- 首次启用 TUN 弹一次 UAC 装服务；之后切挡零弹窗（对应 Mac「一次密码终身用」）。
- `ping`/`curl`/浏览器无代理感知全接管；UDP/53 走 Fake-IP；绕过表（RFC1918/CGNAT/链路本地/隧道服务器 IP）全部生效。
- 强杀 `flowgated.exe` 后重启：路由与 wintun 适配器残留被清理，无路由泄漏断网。
- 非授权用户进程连服务 Named Pipe 被拒；杀软环境（Defender/主流第三方）不报毒不拦截。
- TCP 无代理感知吞吐与 Mac 端同量级（gVisor 栈相同，预期无劣化）。

### M5 — 打包、签名、双端 CI

**交付**：MSIX/MSI 安装包（含 `flowgated.exe` + `wintun.dll` + 服务安装逻辑）；Authenticode 签名流程；`release.yml` 扩展 Windows job（`windows-latest` runner 跑测试 + 打包）；`THIRD_PARTY_NOTICES.md` / 合规测试覆盖全部新依赖。

**验收**：
- `v*` tag 同时产出 Mac DMG/ZIP 与 Windows 安装包 + `SHA256SUMS`。
- 干净 Windows 10/11 虚拟机（x64；如支持，arm64）一键安装→一挡开箱→二挡 UAC →卸载无残留（服务、适配器、注册表代理、配置文件按预期清理/保留）。
- 合规测试覆盖 `go-winio`/wintun 绑定及全部间接依赖，LICENSE 审计通过。

---

## 5. 风险与洁净室合规注意点

### 5.1 技术风险

| 风险 | 等级 | 说明与缓解 |
| :--- | :--- | :--- |
| wintun 驱动分发 | 高 | wintun 是内核驱动，需随包分发已签名二进制 + `wintun.dll`。必须只用官方发布构件并校验哈希/签名；禁止自行编译驱动或引入 wireguard-windows（GPL）的任何部分。wintun 的 arm64 支持已存在但需实测。 |
| 系统代理语义差异 | 中 | Windows 是每用户单条 `ProxyServer`，无「每网络服务」概念；三协议合一（`socks=` 前缀）表达能力弱于 macOS 三个独立项。缓解：快照模型重设计 + UI 文案明确差异。 |
| 进程反查盲区 | 中 | PPL/部分 UWP 进程 `OpenProcess` 失败 → exe 名 fallback；杀软的 HIPS 可能注入 dll 导致 socket 属主偏差。缓解：与 Mac 一致的降级链 + ABI 自检尽早暴露。 |
| 命名管道 squatting | 中 | 全局 `\\.\pipe` 命名空间可被低权进程抢注。缓解：SID 嵌名 + 受限 DACL + 客户端校验服务端签名（见 §2.6）。 |
| 杀软/EDR 干扰 | 中 | TUN+系统代理+服务安装是杀软敏感面。缓解：正规 Authenticode 签名、驱动用官方构件、安装器行为收敛透明；Defender/主流杀软实测矩阵进 M4 验收。 |
| 路由残留断网 | 中 | 强杀后 split-mask 路由/适配器残留 → 用户断网（比 Mac 更严重，wintun adapter 是持久对象）。缓解：状态文件崩溃恢复（已有设计）+ 启动时按 LUID/GUID 枚举清理 + M4 专项验收。 |
| gVisor/依赖在 Windows 的边缘 bug | 低 | gVisor netstack 纯 Go 可移植，但其依赖的 `x/sys` 边缘路径需 Windows runner 实测兜底。 |
| WinUI 3 托盘缺口 | 低 | WinUI 3 的 NotifyIcon 支持历史欠账，用社区方案或 Windows App SDK 新版 API 补。 |

### 5.2 洁净室合规注意点

| 注意点 | 说明 |
| :--- | :--- |
| 新增 Go 依赖三件套 | `go-winio`（MIT，必需）、`golang.zx2c4.com/wintun`（MIT，可选）进入 go.mod 前：① `compliance_test.go` 的 `dependencyAllowlist` 登记；② `THIRD_PARTY_NOTICES.md` 补版权声明；③ 模块图 LICENSE 审计测试自动覆盖。**严禁** sing-box/mihomo/sing-tun/sagernet/clash/v2ray/xray——`forbiddenModuleSubstrings` 已自动拦截，不得绕过。 |
| 驱动 vs 代码依赖 | `wintun.dll` + 内核驱动是**二进制构件分发**而非 Go 模块依赖，合规审计须扩展到「随包二进制」层面：记录版本、来源 URL、SHA-256、MIT 许可证文本附入 notices。 |
| 参考代码边界 | 设计可参考 wireguard/mihomo 的**公开 API 文档与协议规范**，严禁逐行移植其 Go/C 代码（wintun Go binding 若自研需独立实现；用官方 `golang.zx2c4.com/wintun` 库则是合规依赖引用）。 |
| Windows 侧 SDK 许可 | WinUI 3 / .NET / Windows SDK 为 Microsoft 专有 EULA，与 Mac 端使用 Apple SDK/SwiftUI 同类属「OS 供应商 SDK」豁免面；建议老板确认白名单语义涵盖 OS SDK（本方案按涵盖处理）。C# 侧 NuGet 第三方包同样遵守 Apache-2.0/BSD/MIT 白名单。 |
| 签名与供应链 | Authenticode 证书申请、私钥保管（对应 Mac 的 Developer ID + notarization）；CI 中签名步骤的密钥走 GitHub Secrets，不进仓库。 |
| 测试矩阵合规 | Windows runner 上跑合规测试时注意：`go list -m all` 结果与 Mac 一致，但 `x/sys` 的 windows 子包 LICENSE 由同一模块 LICENSE 覆盖，无新增审计面。 |

---

## 6. 决策请求

请老板拍板三项：

1. **UI 路线**：推荐 **A（共享内核 + WinUI 3）**——理由见 §1；若倾向 B 请明示并对 Mac 端处置（保留 SwiftUI 双栈 / 全量迁移）一并决策。
2. **新增依赖**：批准 `github.com/Microsoft/go-winio`（MIT，Named Pipe 必需）；二选一决策 `golang.zx2c4.com/wintun`（MIT）vs 自研 `wintun.dll` 绑定（零依赖、多约 300 行）。
3. **权限形态**：推荐「Windows 服务 + 一次性 UAC」对标 Mac Privileged Helper；若要求「绝不装服务」则降级为每次 TUN UAC 拉起提权 helper（体验受损）。

批准后按 §4 里程碑推进，M1–M2 可先并行启动内核适配，UI 人员到位后开 M3。
