#!/usr/bin/env bash
# =============================================================================
# network-emergency-restore.command 离线测试（全程 mock，不触碰真实系统网络）
# =============================================================================
# 覆盖：
#   1. bash -n 语法检查
#   2. DRY-RUN 干跑：只打印不执行（mock 日志必须为空）
#   3. 模拟快照还原：伪造 network-snapshot.json，验证逐服务代理/DNS 还原命令
#   4. 路由状态文件清理：伪造 flowgate-routes.json，验证逐条路由删除
#   5. 无快照保守路径：只关闭指向 127.* 的本机代理，不碰用户自有代理
#   6. 幂等：连续执行两次均成功
#   7. 伪造路由状态文件：非法接口名/CIDR 拒绝执行
#   8. 伪造快照字段：非法 server/DNS/服务名不进入参数
#
# 用法：bash scripts/test-network-emergency-restore.sh
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${SCRIPT_DIR}/network-emergency-restore.command"

WORKDIR="$(mktemp -d /tmp/fg-restore-test.XXXXXX)"
trap 'rm -rf "$WORKDIR"' EXIT
MOCK_BIN="${WORKDIR}/mock-bin"
MOCK_LOG="${WORKDIR}/calls.log"
mkdir -p "$MOCK_BIN"
export MOCK_LOG

PASS=0
FAIL=0
say()  { printf '%s\n' "$1"; }
ok()   { PASS=$((PASS + 1)); say "  ✅ $1"; }
fail() { FAIL=$((FAIL + 1)); say "  ❌ $1"; }
check_contains() { # $1=描述 $2=期望子串 $3=文件
    if grep -qF -- "$2" "$3"; then ok "$1"; else fail "$1 — 未找到：$2（日志：$(cat "$3" | head -20 | tr '\n' '|')）"; fi
}
check_absent() {
    if grep -qF -- "$2" "$3"; then fail "$1 — 不应出现：$2"; else ok "$1"; fi
}

# -----------------------------------------------------------------------------
# Mock 命令：全部只记录调用到 $MOCK_LOG，不做任何真实系统操作
# -----------------------------------------------------------------------------
mk_mock() { # $1=命令名 $2=脚本体
    cat > "${MOCK_BIN}/$1" <<EOF
#!/bin/bash
echo "$1 \$*" >> "$MOCK_LOG"
$2
EOF
    chmod +x "${MOCK_BIN}/$1"
}

mk_mock pgrep 'case "$*" in *FlowGate*) echo 1111 ;; *flowgated*) echo 2222 ;; *) exit 1 ;; esac'
mk_mock pkill 'exit 0'
mk_mock killall 'exit 1   # 模拟 mDNSResponder 不存在/已退出，验证容错'
mk_mock dscacheutil 'exit 0'
mk_mock launchctl 'exit 1  # 模拟 helper 未运行'
mk_mock ifconfig 'exit 1'
mk_mock rm 'exit 0'
mk_mock route 'exit 1      # 模拟目标路由不存在'
mk_mock sudo 'if [ "${1:-}" = "-v" ]; then exit 0; fi; exec "$@"'

cat > "${MOCK_BIN}/networksetup" <<'EOF'
#!/bin/bash
echo "networksetup $*" >> "$MOCK_LOG"
cmd="${1:-}"
svc="${2:-}"
case "$cmd" in
  -listallnetworkservices)
    printf 'An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nCorpNet\n*Disabled Net\n'
    ;;
  -getwebproxy|-getsecurewebproxy|-getsocksfirewallproxy)
    if [ "$svc" = "CorpNet" ]; then
      printf 'Enabled: Yes\nServer: 10.9.9.9\nPort: 3128\n'
    else
      printf 'Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\n'
    fi
    ;;
  -getdnsservers)
    printf "There aren't any DNS Servers set on %s.\n" "$svc"
    ;;
esac
exit 0
EOF
chmod +x "${MOCK_BIN}/networksetup"

run_restore() {
    env FLOWGATE_EXTRA_PATH="$MOCK_BIN" MOCK_LOG="$MOCK_LOG" "$@" \
        bash "$TARGET" > "${WORKDIR}/out.txt" 2>&1
}

# -----------------------------------------------------------------------------
# 1. 语法检查
# -----------------------------------------------------------------------------
say "==> [1/8] bash -n 语法检查"
if bash -n "$TARGET"; then ok "bash -n 通过"; else fail "bash -n 失败"; fi
if shellcheck "$TARGET" 2>/dev/null; then ok "shellcheck 通过"; else
    if command -v shellcheck >/dev/null; then fail "shellcheck 有告警"; else ok "未安装 shellcheck，跳过"; fi
fi

# -----------------------------------------------------------------------------
# 2. DRY-RUN：不执行任何外部命令
# -----------------------------------------------------------------------------
say "==> [2/8] DRY-RUN 干跑验证"
: > "$MOCK_LOG"
run_restore FLOWGATE_RESTORE_DRY_RUN=1
check_contains "干跑打印恢复步骤" "【3/5】" "${WORKDIR}/out.txt"
check_contains "干跑打印 sudo 命令" "[dry-run] sudo route" "${WORKDIR}/out.txt"
if [ -s "$MOCK_LOG" ]; then fail "DRY-RUN 不应调用任何外部命令：$(cat "$MOCK_LOG")"; else ok "DRY-RUN 未调用外部命令"; fi

# -----------------------------------------------------------------------------
# 3. 模拟快照还原
# -----------------------------------------------------------------------------
say "==> [3/8] 模拟快照还原"
cat > "${WORKDIR}/snapshot.json" <<'EOF'
{
  "version": 1,
  "created_at": "2026-12-10T08:00:00Z",
  "note": "test",
  "ipv4_default_gateway": "192.168.1.1",
  "ipv4_default_interface": "en0",
  "services": [
    {
      "name": "Wi-Fi",
      "http":  {"enabled": true,  "server": "10.0.0.2", "port": 8080},
      "https": {"enabled": false, "server": "",        "port": 0},
      "socks": {"enabled": false, "server": "",        "port": 0},
      "dns_servers": ["223.5.5.5", "8.8.8.8"]
    },
    {
      "name": "Ethernet",
      "http":  {"enabled": false, "server": "", "port": 0},
      "https": {"enabled": false, "server": "", "port": 0},
      "socks": {"enabled": false, "server": "", "port": 0},
      "dns_servers": []
    }
  ]
}
EOF
: > "$MOCK_LOG"
run_restore FLOWGATE_SNAPSHOT_FILE="${WORKDIR}/snapshot.json"
check_contains "发现快照" "使用快照" "${WORKDIR}/out.txt"
check_contains "Wi-Fi HTTP 代理按快照恢复" "networksetup -setwebproxy Wi-Fi 10.0.0.2 8080" "$MOCK_LOG"
check_contains "Wi-Fi HTTP 代理开启" "networksetup -setwebproxystate Wi-Fi on" "$MOCK_LOG"
check_contains "Wi-Fi HTTPS 代理清空" "networksetup -setsecurewebproxy Wi-Fi  0" "$MOCK_LOG"
check_contains "Wi-Fi HTTPS 代理关闭" "networksetup -setsecurewebproxystate Wi-Fi off" "$MOCK_LOG"
check_contains "Wi-Fi SOCKS 代理关闭" "networksetup -setsocksfirewallproxystate Wi-Fi off" "$MOCK_LOG"
check_contains "Wi-Fi DNS 还原" "networksetup -setdnsservers Wi-Fi 223.5.5.5 8.8.8.8" "$MOCK_LOG"
check_contains "Ethernet DNS 复位 DHCP" "networksetup -setdnsservers Ethernet Empty" "$MOCK_LOG"
check_contains "杀 FlowGate 进程" "pkill -x FlowGate" "$MOCK_LOG"
check_contains "杀 flowgated 进程" "pkill -x flowgated" "$MOCK_LOG"
check_contains "停止特权 Helper" "launchctl bootout system/local.flowgate.daemon" "$MOCK_LOG"
check_contains "DNS 缓存刷新" "dscacheutil -flushcache" "$MOCK_LOG"
check_contains "mDNSResponder 容错" "mDNSResponder" "${WORKDIR}/out.txt"

# -----------------------------------------------------------------------------
# 4. 路由状态文件清理
# -----------------------------------------------------------------------------
say "==> [4/8] 路由状态文件清理"
mkdir -p "${WORKDIR}/rt"
cat > "${WORKDIR}/rt/flowgate-routes.json" <<'EOF'
{
  "interface": "utun9",
  "prev_ipv4_gateway": "192.168.1.1",
  "routes": [
    {"family": "-inet",  "cidr": "198.18.0.0/15"},
    {"family": "-inet",  "cidr": "10.0.0.0/8"},
    {"family": "-inet6", "cidr": "fe80::/10"},
    {"family": "-inet",  "cidr": "0.0.0.0/1"}
  ]
}
EOF
mk_mock route 'exit 0   # 第二次起模拟删除成功'
: > "$MOCK_LOG"
run_restore FLOWGATE_SNAPSHOT_FILE="${WORKDIR}/snapshot.json" FLOWGATE_ROUTE_STATE_DIR="${WORKDIR}/rt"
check_contains "删除状态文件路由 inet" "route -n delete -net 198.18.0.0/15" "$MOCK_LOG"
check_contains "删除状态文件路由 inet6" "route -n delete -inet6 -net fe80::/10" "$MOCK_LOG"
check_contains "兜底删除 split-mask 0.0.0.0/1" "route -n delete -net 0.0.0.0/1" "$MOCK_LOG"
check_contains "兜底删除 split-mask 128.0.0.0/1" "route -n delete -net 128.0.0.0/1" "$MOCK_LOG"
check_contains "兜底删除 IPv6 split ::/1" "route -n delete -inet6 -net ::/1" "$MOCK_LOG"
check_contains "残留 utun 接口 down" "ifconfig utun9 down" "$MOCK_LOG"

# -----------------------------------------------------------------------------
# 5. 无快照保守路径：只关本机代理，不动 CorpNet 公司代理
# -----------------------------------------------------------------------------
say "==> [5/8] 无快照保守还原"
: > "$MOCK_LOG"
run_restore FLOWGATE_SNAPSHOT_FILE="${WORKDIR}/nonexistent.json"
check_contains "提示未找到快照" "未找到基线快照" "${WORKDIR}/out.txt"
check_contains "Wi-Fi 本机代理被关闭" "networksetup -setwebproxystate Wi-Fi off" "$MOCK_LOG"
check_contains "Wi-Fi SOCKS 本机代理被关闭" "networksetup -setsocksfirewallproxystate Wi-Fi off" "$MOCK_LOG"
check_absent   "CorpNet 公司代理不被关闭" "setwebproxystate CorpNet off" "$MOCK_LOG"
check_absent   "CorpNet 公司代理不被清空" "setwebproxy CorpNet" "$MOCK_LOG"
check_contains "提示存在非本机代理" "非 FlowGate 设置" "${WORKDIR}/out.txt"

# -----------------------------------------------------------------------------
# 6. 幂等：连续两次执行均成功
# -----------------------------------------------------------------------------
say "==> [6/8] 幂等验证（连续执行两次）"
: > "$MOCK_LOG"
if run_restore FLOWGATE_SNAPSHOT_FILE="${WORKDIR}/snapshot.json" \
   && run_restore FLOWGATE_SNAPSHOT_FILE="${WORKDIR}/snapshot.json"; then
    ok "连续两次执行均返回 0"
else
    fail "重复执行失败"
fi
check_contains "第二次执行正常结束" "紧急恢复流程执行完毕" "${WORKDIR}/out.txt"

# -----------------------------------------------------------------------------
# 7. 伪造路由状态文件：非法接口名与非法 CIDR 一律拒绝（伪造文件被拒绝路径）
# -----------------------------------------------------------------------------
say "==> [7/8] 伪造路由状态文件拒绝执行"
cat > "${WORKDIR}/rt/flowgate-routes-evil.json" <<'EOF'
{
  "interface": "en0",
  "routes": [
    {"family": "-inet",  "cidr": "garbage-not-cidr"},
    {"family": "-inet",  "cidr": "10.0.0.0/33"},
    {"family": "-inet",  "cidr": "999.1.1.1/8"},
    {"family": "-inet",  "cidr": "8.8.8.8"},
    {"family": "-inet6", "cidr": "fe80::/10"}
  ]
}
EOF
: > "$MOCK_LOG"
run_restore FLOWGATE_SNAPSHOT_FILE="${WORKDIR}/snapshot.json" FLOWGATE_ROUTE_STATE_DIR="${WORKDIR}/rt"
check_absent   "伪造接口 en0 不被 down"      "ifconfig en0"                         "$MOCK_LOG"
check_absent   "伪造接口 en0 不被 destroy"   "en0 destroy"                         "$MOCK_LOG"
check_contains "非法接口名有中文告警"        "非法接口名"                          "${WORKDIR}/out.txt"
check_absent   "非 CIDR 值不执行删除"        "route -n delete -net garbage-not-cidr" "$MOCK_LOG"
check_absent   "越界 v4 前缀不执行"          "route -n delete -net 10.0.0.0/33"      "$MOCK_LOG"
check_absent   "越界 v4 段值不执行"          "route -n delete -net 999.1.1.1/8"      "$MOCK_LOG"
check_absent   "缺前缀地址不执行"            "route -n delete -net 8.8.8.8"          "$MOCK_LOG"
check_contains "非法 CIDR 有中文告警"        "非法 CIDR"                           "${WORKDIR}/out.txt"
check_contains "同文件合法 inet6 仍被删"     "route -n delete -inet6 -net fe80::/10" "$MOCK_LOG"
check_contains "合法 utun 接口仍被处理"      "ifconfig utun9 down"                  "$MOCK_LOG"

# -----------------------------------------------------------------------------
# 8. 伪造快照字段白名单：非法 server/DNS/服务名不进入 networksetup 参数位
# -----------------------------------------------------------------------------
say "==> [8/8] 伪造快照字段白名单校验"
cat > "${WORKDIR}/snapshot-evil.json" <<'EOF'
{
  "version": 1,
  "created_at": "2026-12-10T09:00:00Z",
  "services": [
    {
      "name": "Wi-Fi",
      "http":  {"enabled": true,  "server": "$(touch /tmp/fg-evil)", "port": 8080},
      "https": {"enabled": true,  "server": "-setdnsservers",        "port": 8080},
      "socks": {"enabled": false, "server": "",                      "port": 0},
      "dns_servers": ["1.2.3.4", "bogus dns", "-v"]
    },
    {
      "name": "-getwebproxy",
      "http":  {"enabled": true, "server": "9.9.9.9", "port": 1},
      "https": {"enabled": false, "server": "",       "port": 0},
      "socks": {"enabled": false, "server": "",       "port": 0},
      "dns_servers": []
    }
  ]
}
EOF
: > "$MOCK_LOG"
run_restore FLOWGATE_SNAPSHOT_FILE="${WORKDIR}/snapshot-evil.json"
check_absent   "shell 片段 server 不进入参数" '$(touch /tmp/fg-evil)'        "$MOCK_LOG"
check_absent   "横线前缀 server 不进入参数"  "-setsecurewebproxy Wi-Fi -setdnsservers" "$MOCK_LOG"
check_contains "非法 server 有中文告警"      "server 非法"                   "${WORKDIR}/out.txt"
check_contains "合法 DNS 值保留"             "setdnsservers Wi-Fi 1.2.3.4"   "$MOCK_LOG"
check_absent   "带空格 DNS 不进入参数"       "bogus dns"                     "$MOCK_LOG"
check_absent   "横线前缀 DNS 不进入参数"     "Wi-Fi 1.2.3.4 -v"              "$MOCK_LOG"
check_absent   "伪造服务名不作参数"          "-getwebproxy"                  "$MOCK_LOG"
check_contains "非法服务名有中文告警"        "服务名非法"                    "${WORKDIR}/out.txt"

# -----------------------------------------------------------------------------
say ""
say "======================================"
say "  结果：通过 $PASS 项 / 失败 $FAIL 项"
say "======================================"
[ "$FAIL" -eq 0 ]
