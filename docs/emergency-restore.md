# FlowGate 系统状态改动面与紧急恢复

本文档盘点 FlowGate 会更改的全部系统状态、接管前快照机制，以及
`scripts/network-emergency-restore.command` 一键兜底恢复脚本的工作方式。

## 一、FlowGate 会改动的系统状态清单

| # | 改动面 | 发起方 | 具体内容 | 自带持久化/恢复机制 |
|---|--------|--------|----------|---------------------|
| 1 | 系统代理（每个网络服务的 HTTP/HTTPS/SOCKS） | App 侧 `SystemProxyManager`（一挡 `local_gateway` 可选接管） | `networksetup -setwebproxy/-setsecurewebproxy/-setsocksfirewallproxy` + 对应 `…proxystate on` | 接管前全量备份到 `~/Library/Application Support/FlowGate/system-proxy-backup.json`，停止/退出/崩溃后自动原子恢复 |
| 2 | utun 虚拟网卡 | Go 引擎 `platform.OpenTun`（二挡 `utun_tun`） | `PF_SYSTEM/SYSPROTO_CONTROL` + `com.apple.net.utun_control` 内核控制套接字；`ifconfig utunN inet/inet6` 配置地址与 MTU | utun 设备随进程 fd 关闭自动销毁（内核回收） |
| 3 | 系统路由表 | Go 引擎 `DarwinTunDevice.ConfigureRoutes` | `route -n add -net`：utun CIDR 接口路由；绕过路由（RFC1918/CGNAT/link-local/组播/上游隧道服务器 → 物理网关）；split-mask 默认劫持 `0.0.0.0/1`、`128.0.0.0/1`（及 IPv6 时 `::/1`、`8000::/1`） | 已安装路由逐条持久化到 `flowgate-routes.json`（root: `/var/run/`；用户: `$TMPDIR/flowgate-routes-<uid>.json`），正常关闭逐条删除，下次启动清理崩溃残留 |
| 4 | 特权 Helper / launchd | App 侧 `PrivilegedHelperManager`（仅启用 TUN 挡位时一次性授权安装） | 二进制 `/Library/PrivilegedHelperTools/local.flowgate.daemon`、LaunchDaemon `/Library/LaunchDaemons/local.flowgate.daemon.plist`（KeepAlive+RunAtLoad）、socket `/var/run/flowgate.sock`、配置 `/Library/Application Support/FlowGate/config.json`、日志 `/var/log/flowgate-daemon*.log` | 设置页可一键卸载（bootout + 删二进制/plist/socket） |
| 5 | 本地监听端口与 Unix Socket | Go 引擎 / App `FlowGateDaemonManager` | `local_gateway` 混合代理监听 `127.0.0.1:7890`（可配）；用户态 RPC socket `$TMPDIR/flowgate-<uid>.sock`（0660） | 进程退出即释放 |
| 6 | 系统 DNS | **不改动** | FlowGate 从不调用 `-setdnsservers`；DNS 拦截仅发生在 TUN 内部（UDP/53 → Fake-IP 池） | —（但断网恢复时会刷新系统 DNS 缓存，见下） |
| 7 | pf 防火墙规则 | **不使用** | 全仓无任何 `pfctl`/pf 配置写入 | — |
| 8 | 进程 | — | `FlowGate`（App）、`flowgated`（用户态引擎）、`local.flowgate.daemon`（root 特权守护，launchd KeepAlive 监管） | — |

## 二、接管前基线快照

固定位置：`~/Library/Application Support/FlowGate/network-snapshot.json`（0600 权限）。

- **谁在写**：App 侧 `NetworkSnapshotManager`（`macos/FlowGateCore/NetworkSnapshotManager.swift`）。
- **何时刷新**：仅在 FlowGate 未持有任何接管时刷新——App 启动 bootstrap（完成崩溃遗留代理恢复之后）、开启系统代理前、切换 TUN 挡位前。只要代理处于托管中或 TUN 正在运行就不覆盖，保证快照始终记录「本机真实基线」而非 FlowGate 注入的状态。
- **并发写安全**：`NSLock` 串行化采集 + `.atomic` 写文件（先写临时文件再 rename），不会留下半截 JSON。
- **Go 引擎侧**：`flowgate-routes.json` 状态文件额外记录接管前的 IPv4/IPv6 默认网关与网卡（`prev_ipv4_gateway`/`prev_ipv4_interface`/…），同样改为原子写；脚本据此核对并逐条删除已安装路由。

快照格式（version 1）：

```json
{
  "version": 1,
  "created_at": "2026-12-10T08:00:00.000Z",
  "note": "FlowGate 接管前的系统网络基线快照…",
  "ipv4_default_gateway": "192.168.1.1",
  "ipv4_default_interface": "en0",
  "ipv6_default_gateway": null,
  "ipv6_default_interface": null,
  "services": [
    {
      "name": "Wi-Fi",
      "http":  {"enabled": true,  "server": "10.0.0.2", "port": 8080},
      "https": {"enabled": false, "server": "",        "port": 0},
      "socks": {"enabled": false, "server": "",        "port": 0},
      "dns_servers": ["223.5.5.5"]
    }
  ]
}
```

`dns_servers` 为空数组表示该服务当时是「自动获取（DHCP）」。

## 三、紧急恢复脚本

`scripts/network-emergency-restore.command`（`chmod +x`，Finder 双击即在终端运行；打包时拷入 `FlowGate.app/Contents/Resources/`，App 每次启动同步一份到 `~/Applications/FlowGate-网络紧急恢复.command`）。App 内「设置 → 网络故障自救 → 紧急恢复网络」按钮经确认弹窗后调用同一脚本（osascript 管理员授权）。

执行流程：

1. **杀残留进程**：`pkill -x FlowGate` / `pkill -x flowgated`（含 root 实例），`launchctl bootout system/local.flowgate.daemon` 停住 KeepAlive 特权 Helper，删除 `/var/run/flowgate.sock`；
2. **还原代理与 DNS**：有快照 → `plutil -extract` 逐服务读取并按快照还原三类代理与 DNS（空数组 → `-setdnsservers Empty` 回 DHCP）；无快照 → 保守兜底，仅关闭指向 `127.*`/`::1`/`localhost` 的本机代理（FlowGate 本地网关特征），不碰用户自有代理；
3. **清路由/utun**：按 `flowgate-routes*.json` 逐条 `route -n delete`，并兜底删除四个 split-mask 劫持项；对状态文件记录的 utun 接口执行 `ifconfig down/destroy`（正常情况 utun 已随进程退出被内核销毁）；
4. **刷 DNS 缓存**：`dscacheutil -flushcache` + `killall -HUP mDNSResponder`（容忍其不存在）。

设计约束：幂等（每步容忍"已恢复"状态）、断网可运行、只用 macOS 自带工具（networksetup/route/ifconfig/plutil/launchctl/dscacheutil/killall）、全程中文输出、结尾附验证方式。`plutil -extract` 需 macOS 12+（本工具面向 macOS 14+）。需要 root 的步骤通过 `sudo` 逐项提权：双击运行时先在终端 `sudo -v` 预取凭据；授权失败则降级跳过并继续，绝不中断。

防伪造约束：以 root 直跑（`sudo bash`）时路由状态文件只采信 `/var/run` 下或 root 拥有的（用户 `$TMPDIR` 文件一律忽略），状态文件中的 `interface` 强制 `^utun[0-9]+$`、`cidr` 强制合法 v4/v6 前缀；跨用户快照只采信 root/admin 组成员拥有的文件，快照中的服务名/server/DNS 值经语法白名单校验后才进入 `networksetup` 参数；root 直跑时 `FLOWGATE_EXTRA_PATH`/`FLOWGATE_SNAPSHOT_FILE`/`FLOWGATE_ROUTE_STATE_DIR` 测试钩子一律忽略（仅 DRY-RUN 放行）。

## 四、测试方式（不会对真实机器做任何网络改动）

```bash
bash scripts/test-network-emergency-restore.sh
```

离线 mock 测试：`FLOWGATE_EXTRA_PATH` 注入 mock 的 networksetup/route/launchctl/pkill/pgrep/killall/dscacheutil/sudo，全部调用仅记录到日志文件。覆盖：`bash -n` 语法检查、`FLOWGATE_RESTORE_DRY_RUN=1` 干跑零外部调用、伪造快照逐服务还原断言、伪造 `flowgate-routes.json` 逐条删路由断言、无快照保守路径（验证不误关 CorpNet 公司代理）、连续两次执行幂等、mDNSResponder 不存在时容错。
