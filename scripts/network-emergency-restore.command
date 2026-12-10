#!/bin/bash
# =============================================================================
# FlowGate 网络紧急恢复（一键兜底）
# =============================================================================
# 用途：当 FlowGate 的系统代理 / TUN 接管异常导致断网、App 无法自救时，
#       双击本文件（或终端执行）即可把系统网络恢复到接管前状态。
#
# 步骤：1) 停止 FlowGate / flowgated 残留进程（含特权 Helper）
#       2) 有快照 → 按快照逐服务还原代理与 DNS；无快照 → 保守关闭本机回环代理
#       3) 清理 FlowGate 安装的残留路由与 utun 痕迹
#       4) 刷新 DNS 缓存（dscacheutil + mDNSResponder）
#
# 特性：幂等（重复执行无害）· 断网可运行 · 仅使用 macOS 自带工具 · 全程中文提示
# 依赖：plutil -extract 需 macOS 12+（本工具面向 macOS 14+ 的 FlowGate，无兼容负担）
#
# 测试/调试开关（正常使用无需设置；以 root 直跑时除 DRY_RUN 外一律忽略，
# 防止同 uid 进程注入 PATH/快照/状态文件驱动提权操作）：
#   FLOWGATE_RESTORE_DRY_RUN=1        只打印将执行的命令，不改动任何系统状态
#   FLOWGATE_SNAPSHOT_FILE=<路径>     指定网络基线快照文件
#   FLOWGATE_EXTRA_PATH=<目录>        附加命令搜索目录（mock 测试用）
#   FLOWGATE_ROUTE_STATE_DIR=<目录>   附加路由状态文件搜索目录
#   FLOWGATE_RESTORE_NO_KILL=1        跳过杀进程步骤（测试用）
# =============================================================================

set -u

# root 直跑（sudo bash …command）时中和所有测试钩子环境变量：sudo 保留
# TMPDIR/HOME 等用户环境，同 uid 进程可预置这些变量劫持 PATH 或注入伪造
# 快照/路由状态文件让 root 执行任意网络操作。DRY-RUN 纯打印，予以放行。
if [ "${EUID:-$(id -u)}" -eq 0 ] && [ "${FLOWGATE_RESTORE_DRY_RUN:-0}" != "1" ]; then
    unset FLOWGATE_EXTRA_PATH FLOWGATE_SNAPSHOT_FILE FLOWGATE_ROUTE_STATE_DIR
fi

# 确定性 PATH：系统自带工具目录齐全，FLOWGATE_EXTRA_PATH 供测试注入 mock 命令。
PATH="${FLOWGATE_EXTRA_PATH:+$FLOWGATE_EXTRA_PATH:}/usr/bin:/bin:/usr/sbin:/sbin:${PATH}"
export PATH

DRY_RUN="${FLOWGATE_RESTORE_DRY_RUN:-0}"
NO_KILL="${FLOWGATE_RESTORE_NO_KILL:-0}"
HELPER_LABEL="local.flowgate.daemon"
HELPER_SOCKET="/var/run/flowgate.sock"

step()  { printf '\n\033[1m【%s】%s\033[0m\n' "$1" "$2"; }
info()  { printf '    %s\n' "$1"; }
ok()    { printf '    ✔ %s\n' "$1"; }
warn()  { printf '    ⚠ %s\n' "$1"; }
dry()   { printf '    [dry-run] %s\n' "$1"; }

# 普通权限命令（dry-run 时只打印）
run_cmd() {
    if [ "$DRY_RUN" = "1" ]; then dry "$*"; return 0; fi
    "$@"
}

SUDO_OK=0
# 需要 root 权限的命令；未执行（无权限/被跳过）时返回非 0，调用方按「未改动」处理。
run_root() {
    if [ "$DRY_RUN" = "1" ]; then dry "sudo $*"; return 0; fi
    if [ "$EUID" -eq 0 ]; then
        "$@"
    elif [ "$SUDO_OK" = "1" ]; then
        sudo "$@"
    else
        warn "跳过（需要管理员权限）：$*"
        return 1
    fi
}

# --- 伪造文件防护（路由状态文件 / 快照都可能由同 uid 或低权账户投放） --------

# 校验 CIDR 形如 addr/plen：v4 四段点分、段值 ≤255、前缀 ≤32；
# v6 仅十六进制与冒号、前缀 ≤128。任何其他内容不进入 route delete 参数。
valid_cidr() {
    case "$1" in *[!0-9A-Fa-f.:/]*) return 1 ;; esac
    local addr="${1%%/*}" plen="${1##*/}"
    [ "$addr" = "$1" ] && return 1   # 必须显式带前缀长度
    case "$plen" in *[!0-9]* | '') return 1 ;; esac
    case "$addr" in
        *:*)
            [ "$plen" -le 128 ]
            ;;
        *)
            [ "$plen" -le 32 ] || return 1
            [[ "$addr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
            local IFS='.' o
            for o in $addr; do [ "$o" -le 255 ] || return 1; done
            ;;
    esac
}

# 接口名白名单：只认 utunN。伪造的 en0/en1 等绝不允许进入 ifconfig。
valid_utun() { [[ "$1" =~ ^utun[0-9]+$ ]]; }

# root 直跑时路由状态文件只信任 /var/run 下或 root 拥有的：
# sudo 保留用户 TMPDIR，用户目录里同 uid 可伪造的文件一律不采信。
route_file_trusted() {
    [ "$EUID" -ne 0 ] && return 0
    case "$1" in /var/run/*) return 0 ;; esac
    [ "$(stat -f %u "$1" 2>/dev/null)" = "0" ]
}

# 跨用户快照只信任 root 或 admin 组成员拥有的文件（低权账户不可伪造）。
snapshot_owner_trusted() {
    local owner
    owner="$(stat -f %Su "$1" 2>/dev/null)" || return 1
    [ "$owner" = "root" ] && return 0
    dsmemberutil checkmembership -U "$owner" -G admin 2>/dev/null | grep -q 'is a member'
}

# 快照 server 字段语法白名单（主机名/IP），防任意值注入 networksetup 参数位。
valid_host_token() {
    [[ "$1" =~ ^[A-Za-z0-9._:-]+$ ]] && [[ "$1" != -* ]]
}

# DNS 服务器字段更严：仅 IPv4/IPv6 字面量字符集。
valid_ip_token() {
    [[ "$1" =~ ^[0-9A-Fa-f.:]+$ ]] && [[ "$1" != -* ]]
}

printf '\n=====================================================\n'
printf '  FlowGate 网络紧急恢复（一键兜底）\n'
printf '=====================================================\n'
if [ "$DRY_RUN" = "1" ]; then
    printf '  当前为 DRY-RUN 演练模式：只打印命令，不改动系统。\n'
fi
printf '  本脚本将停止 FlowGate 接管并还原系统网络设置。\n'

# -----------------------------------------------------------------------------
# 预备：管理员权限（杀特权进程、删路由、刷 DNS 缓存需要 root）
# -----------------------------------------------------------------------------
if [ "$DRY_RUN" != "1" ] && [ "$EUID" -ne 0 ]; then
    echo ""
    echo "  部分清理操作需要管理员权限。"
    echo "  接下来可能要求输入本机开机密码（输入时屏幕不显示字符）。"
    if sudo -v 2>/dev/null; then
        SUDO_OK=1
    else
        warn "未获得管理员权限：将只执行普通用户可做的还原步骤。"
    fi
fi
if [ "$EUID" -eq 0 ]; then SUDO_OK=1; fi

# -----------------------------------------------------------------------------
# 第 1 步：停止 FlowGate / flowgated 残留进程
# -----------------------------------------------------------------------------
step "1/5" "停止 FlowGate / flowgated 残留进程"
if [ "$NO_KILL" = "1" ]; then
    info "已按 FLOWGATE_RESTORE_NO_KILL=1 跳过杀进程步骤。"
elif [ "$DRY_RUN" = "1" ]; then
    dry "pgrep -x FlowGate / flowgated   （探测残留进程）"
    dry "pkill -x FlowGate               （如存在则结束）"
    dry "pkill -x flowgated              （如存在则结束，含特权进程）"
    dry "sudo launchctl bootout system/$HELPER_LABEL"
    dry "sudo rm -f $HELPER_SOCKET"
else
    APP_PIDS="$(pgrep -x FlowGate 2>/dev/null || true)"
    D_PIDS="$(pgrep -x flowgated 2>/dev/null || true)"
    if [ -n "$APP_PIDS" ]; then
        info "发现 FlowGate App 进程 (PID: $(echo "$APP_PIDS" | tr '\n' ' '))，正在结束…"
        run_cmd pkill -x FlowGate || true
    fi
    if [ -n "$D_PIDS" ]; then
        info "发现 flowgated 进程 (PID: $(echo "$D_PIDS" | tr '\n' ' '))，正在结束…"
        run_cmd pkill -x flowgated 2>/dev/null || true
        run_root pkill -x flowgated 2>/dev/null || true
    fi
    # 特权 Helper 由 launchd 监管（KeepAlive），必须 bootout 才能真正停住。
    if run_root launchctl bootout "system/$HELPER_LABEL" 2>/dev/null; then
        ok "已停止特权 Helper：${HELPER_LABEL}（配置保留，下次正常使用 FlowGate 会自动加载）"
    else
        info "特权 Helper 未在运行、已停止或未获授权，跳过。"
    fi
    run_root rm -f "$HELPER_SOCKET" 2>/dev/null || true
    if [ -z "$APP_PIDS" ] && [ -z "$D_PIDS" ]; then
        ok "没有正在运行的 FlowGate / flowgated 进程。"
    else
        ok "残留进程已清理。"
    fi
fi

# -----------------------------------------------------------------------------
# 第 2 步：定位网络基线快照
# -----------------------------------------------------------------------------
step "2/5" "查找接管前网络基线快照（network-snapshot.json）"
SNAPSHOT_FILE="${FLOWGATE_SNAPSHOT_FILE:-}"
if [ -z "$SNAPSHOT_FILE" ]; then
    # 提权运行（sudo/root）时快照归属判定：sudo 下 HOME 可能仍指调用者家目录，
    # 显式以 SUDO_USER 家目录为首选；/Users/*/ 跨用户候选只采信 root/admin
    # 组成员拥有的文件，防止低权账户伪造快照让管理员把代理/DNS 写歪。
    SNAP_HOME="$HOME"
    if [ "$EUID" -eq 0 ] && [[ "${SUDO_USER:-}" =~ ^[a-zA-Z_][a-zA-Z0-9_-]*$ ]]; then
        SNAP_HOME="$(eval "printf '%s' ~${SUDO_USER}" 2>/dev/null || printf '%s' "$HOME")"
    fi
    CANDIDATES=""
    [ -f "$SNAP_HOME/Library/Application Support/FlowGate/network-snapshot.json" ] \
        && CANDIDATES="$SNAP_HOME/Library/Application Support/FlowGate/network-snapshot.json"
    for f in /Users/*/Library/Application\ Support/FlowGate/network-snapshot.json; do
        [ -f "$f" ] || continue
        case "$f" in
            "$SNAP_HOME"/*) ;;   # 首选家目录内的文件始终可信
            *)
                if ! snapshot_owner_trusted "$f"; then
                    warn "忽略不可信快照（属主非 root/admin）：$f"
                    continue
                fi
                ;;
        esac
        CANDIDATES="$CANDIDATES
$f"
    done
    [ -f "/Library/Application Support/FlowGate/network-snapshot.json" ] \
        && CANDIDATES="$CANDIDATES
/Library/Application Support/FlowGate/network-snapshot.json"
    SNAPSHOT_FILE="$(echo "$CANDIDATES" | while IFS= read -r f; do
        [ -f "$f" ] && stat -f '%m %N' "$f" 2>/dev/null
    done | sort -rn | head -n 1 | cut -d' ' -f2-)"
fi

USE_SNAPSHOT=0
if [ -n "$SNAPSHOT_FILE" ] && [ -f "$SNAPSHOT_FILE" ] \
    && plutil -convert xml1 -o /dev/null "$SNAPSHOT_FILE" >/dev/null 2>&1; then
    USE_SNAPSHOT=1
    ok "使用快照：$SNAPSHOT_FILE"
elif [ -n "$SNAPSHOT_FILE" ] && [ -f "$SNAPSHOT_FILE" ]; then
    warn "快照文件无法解析，改用保守还原：$SNAPSHOT_FILE"
else
    warn "未找到基线快照，将使用保守默认还原（仅关闭指向本机回环的代理）。"
fi

# plutil 取值助手：直接从 JSON 快照抽取字段，取不到输出空串
px() { plutil -extract "$1" raw -o - "$SNAPSHOT_FILE" 2>/dev/null || true; }

# -----------------------------------------------------------------------------
# 第 3 步：还原各网络服务的 HTTP/HTTPS/SOCKS 代理与 DNS
# -----------------------------------------------------------------------------
step "3/5" "还原各网络服务的系统代理与 DNS"

# 单个协议还原：$1=服务名 $2=set 命令 $3=state 命令 $4=enabled $5=server $6=port
restore_proto() {
    local svc="$1" setcmd="$2" statecmd="$3" enabled="$4" server="$5" port="${6:-0}"
    if [ "$enabled" = "true" ] && [ -n "$server" ] && [ "$port" -gt 0 ] 2>/dev/null; then
        if ! valid_host_token "$server"; then
            warn "  服务「${svc}」$setcmd 快照 server 非法，已跳过：$server"
            return 0
        fi
        if run_cmd networksetup "$setcmd" "$svc" "$server" "$port" \
            && run_cmd networksetup "$statecmd" "$svc" "on"; then
            info "  服务「${svc}」$setcmd → 恢复为 $server:${port}（开）"
        else
            warn "  服务「${svc}」$setcmd 恢复失败（继续）"
        fi
    else
        run_cmd networksetup "$setcmd" "$svc" "" "0" 2>/dev/null
        if run_cmd networksetup "$statecmd" "$svc" "off"; then
            info "  服务「${svc}」$setcmd → 已关闭"
        else
            warn "  服务「${svc}」$setcmd 关闭失败（继续）"
        fi
    fi
}

# 保守路径：只关闭指向本机回环的代理（FlowGate 本地网关特征），不动用户自有代理
conservative_proxy_off() {
    local svc="$1" getcmd="$2" setcmd="$3" statecmd="$4"
    local out enabled server
    out="$(networksetup "$getcmd" "$svc" 2>/dev/null || true)"
    enabled="$(echo "$out" | awk -F': *' 'tolower($1)=="enabled"{print tolower($2)}')"
    server="$(echo "$out" | awk -F': *' 'tolower($1)=="server"{print $2}')"
    case "$enabled/$server" in
        yes/127.*|yes/localhost*|yes/::1*)
            run_cmd networksetup "$setcmd" "$svc" "" "0" 2>/dev/null
            if run_cmd networksetup "$statecmd" "$svc" "off"; then
                info "  服务「${svc}」$statecmd → 已关闭本机代理 ($server)"
            else
                warn "  服务「${svc}」$statecmd 关闭失败（继续）"
            fi
            ;;
        yes/*)
            warn "  服务「${svc}」存在非本机代理 ($server)，非 FlowGate 设置，已跳过。"
            ;;
        *)
            info "  服务「${svc}」$statecmd 本就是关闭状态，跳过。"
            ;;
    esac
}

if [ "$USE_SNAPSHOT" = "1" ]; then
    info "按快照逐项还原（快照时间：$(px created_at)）："
    i=0
    while :; do
        svc="$(px "services.$i.name")"
        [ -z "$svc" ] && break
        if [[ "$svc" == -* ]] || [[ "$svc" == *$'\n'* ]]; then
            warn "快照中服务名非法（疑似参数注入），已跳过：$svc"
            i=$((i + 1))
            continue
        fi
        info "还原网络服务「${svc}」："
        restore_proto "$svc" "-setwebproxy"           "-setwebproxystate"           "$(px "services.$i.http.enabled")"  "$(px "services.$i.http.server")"  "$(px "services.$i.http.port")"
        restore_proto "$svc" "-setsecurewebproxy"     "-setsecurewebproxystate"     "$(px "services.$i.https.enabled")" "$(px "services.$i.https.server")" "$(px "services.$i.https.port")"
        restore_proto "$svc" "-setsocksfirewallproxy" "-setsocksfirewallproxystate" "$(px "services.$i.socks.enabled")" "$(px "services.$i.socks.server")" "$(px "services.$i.socks.port")"
        # DNS：快照为空数组 = 自动获取(DHCP) → 用 Empty 复位；否则还原记录的服务器。
        DNS_LIST=()
        j=0
        while :; do
            dns="$(px "services.$i.dns_servers.$j")"
            [ -z "$dns" ] && break
            if valid_ip_token "$dns"; then
                DNS_LIST+=("$dns")
            else
                warn "  服务「${svc}」快照 DNS 值非法，已跳过：$dns"
            fi
            j=$((j + 1))
        done
        if [ "${#DNS_LIST[@]}" -gt 0 ]; then
            if run_cmd networksetup -setdnsservers "$svc" "${DNS_LIST[@]}"; then
                info "  服务「${svc}」DNS → 还原为 ${DNS_LIST[*]}"
            else
                warn "  服务「${svc}」DNS 还原失败（继续）"
            fi
        else
            if run_cmd networksetup -setdnsservers "$svc" "Empty"; then
                info "  服务「${svc}」DNS → 恢复为自动获取 (DHCP)"
            else
                warn "  服务「${svc}」DNS 复位失败（继续）"
            fi
        fi
        i=$((i + 1))
    done
    if [ "$i" -eq 0 ]; then
        warn "快照中没有任何网络服务记录，改为执行保守代理清理。"
        USE_SNAPSHOT=0
    fi
fi

if [ "$USE_SNAPSHOT" = "0" ] && [ "$DRY_RUN" = "1" ]; then
    dry "networksetup -listallnetworkservices        （列出网络服务）"
    dry "networksetup -get(web|secureweb|socksfirewall)proxy <服务>   （探测是否指向本机回环）"
    dry "networksetup -set…proxystate <服务> off      （仅关闭指向 127.*/::1/localhost 的代理）"
elif [ "$USE_SNAPSHOT" = "0" ]; then
    info "无快照：对每个启用的网络服务执行保守代理清理（仅关闭指向 127.*/::1/localhost 的代理）。"
    SERVICES="$(networksetup -listallnetworkservices 2>/dev/null | sed -e '1d' -e '/^$/d' -e '/^\*/d' || true)"
    if [ -z "$SERVICES" ]; then
        warn "未能列出网络服务（networksetup 不可用或无权限），跳过代理清理。"
    else
        echo "$SERVICES" | while IFS= read -r svc; do
            [ -z "$svc" ] && continue
            info "检查网络服务「${svc}」："
            conservative_proxy_off "$svc" "-getwebproxy"           "-setwebproxy"           "-setwebproxystate"
            conservative_proxy_off "$svc" "-getsecurewebproxy"     "-setsecurewebproxy"     "-setsecurewebproxystate"
            conservative_proxy_off "$svc" "-getsocksfirewallproxy" "-setsocksfirewallproxy" "-setsocksfirewallproxystate"
        done
        info "DNS 不做改动（无快照无法确认基线；如怀疑 DNS 被改，请在系统设置中核对）。"
    fi
fi

# -----------------------------------------------------------------------------
# 第 4 步：清理 FlowGate 残留路由与 utun 痕迹
# -----------------------------------------------------------------------------
step "4/5" "清理 FlowGate 残留路由与 utun 痕迹"

# 4a) 引擎路由状态文件（flowgate-routes*.json）逐条删除。
# root 直跑时只采信 /var/run 或 root 拥有的文件——sudo 保留用户 TMPDIR，
# 同 uid 可伪造文件驱动 root 的 route/ifconfig。
ROUTE_FILES=""
for d in /var/run "${TMPDIR:-/tmp}" ${FLOWGATE_ROUTE_STATE_DIR:-}; do
    [ -d "$d" ] || continue
    for f in "$d"/flowgate-routes*.json; do
        if [ -f "$f" ]; then
            if route_file_trusted "$f"; then
                ROUTE_FILES="$ROUTE_FILES
$f"
            else
                warn "忽略不可信的路由状态文件（非 /var/run 且非 root 所有）：$f"
            fi
        fi
    done
done

UTUN_IFS=""
if [ -n "$ROUTE_FILES" ]; then
    echo "$ROUTE_FILES" | while IFS= read -r rf; do
        [ -z "$rf" ] && continue
        info "按路由状态文件清理：$rf"
        k=0
        while :; do
            cidr="$(plutil -extract "routes.$k.cidr" raw -o - "$rf" 2>/dev/null || true)"
            [ -z "$cidr" ] && break
            fam="$(plutil -extract "routes.$k.family" raw -o - "$rf" 2>/dev/null || true)"
            if ! valid_cidr "$cidr"; then
                warn "  状态文件含非法 CIDR，已跳过：$cidr"
                k=$((k + 1))
                continue
            fi
            if [ "$fam" = "-inet6" ]; then
                if run_root route -n delete -inet6 -net "$cidr" 2>/dev/null; then
                    [ "$DRY_RUN" = "1" ] || info "  已删除路由 (inet6)：$cidr"
                else
                    info "  路由 $cidr 不存在、已删除或未获授权，跳过。"
                fi
            else
                if run_root route -n delete -net "$cidr" 2>/dev/null; then
                    [ "$DRY_RUN" = "1" ] || info "  已删除路由：$cidr"
                else
                    info "  路由 $cidr 不存在、已删除或未获授权，跳过。"
                fi
            fi
            k=$((k + 1))
        done
    done
    # 收集状态文件里记录的 utun 接口名
    UTUN_IFS="$(echo "$ROUTE_FILES" | while IFS= read -r rf; do
        [ -z "$rf" ] && continue
        plutil -extract interface raw -o - "$rf" 2>/dev/null || true
    done | sort -u)"
else
    info "未找到 flowgate-routes 状态文件。"
fi

# 4b) 无论有无状态文件，都兜底删除 FlowGate 的 split-mask 劫持路由（幂等）
info "兜底删除 FlowGate 默认路由劫持项（不存在则自动跳过）："
for cidr in "0.0.0.0/1" "128.0.0.0/1"; do
    if run_root route -n delete -net "$cidr" 2>/dev/null; then
        [ "$DRY_RUN" = "1" ] || info "  已删除：$cidr"
    else
        info "  $cidr 不存在、已清理或未获授权，跳过。"
    fi
done
for cidr in "::/1" "8000::/1"; do
    if run_root route -n delete -inet6 -net "$cidr" 2>/dev/null; then
        [ "$DRY_RUN" = "1" ] || info "  已删除 (inet6)：$cidr"
    else
        info "  $cidr 不存在、已清理或未获授权，跳过。"
    fi
done

# 4c) utun 接口随 flowgated 进程退出会自动销毁；对状态文件残留的接口名兜底 down/destroy。
if [ -n "$UTUN_IFS" ]; then
    echo "$UTUN_IFS" | while IFS= read -r uif; do
        [ -z "$uif" ] && continue
        if ! valid_utun "$uif"; then
            warn "  状态文件含非法接口名，已跳过：$uif"
            continue
        fi
        if run_root ifconfig "$uif" down 2>/dev/null; then
            [ "$DRY_RUN" = "1" ] || info "  已将接口 $uif 置为 down"
        else
            info "  接口 $uif 已不存在或未获授权，跳过。"
        fi
        run_root ifconfig "$uif" destroy 2>/dev/null || true
    done
else
    info "无 FlowGate 残留的 utun 接口记录（utun 会随进程退出自动销毁）。"
fi

# -----------------------------------------------------------------------------
# 第 5 步：刷新系统 DNS 缓存
# -----------------------------------------------------------------------------
step "5/5" "刷新系统 DNS 缓存"
if run_root dscacheutil -flushcache 2>/dev/null; then
    [ "$DRY_RUN" = "1" ] || ok "已执行 dscacheutil -flushcache"
else
    warn "dscacheutil -flushcache 未执行成功（可能需要管理员权限）。"
fi
if [ "$DRY_RUN" = "1" ]; then
    dry "sudo killall -HUP mDNSResponder"
elif [ "$EUID" -eq 0 ] || [ "$SUDO_OK" = "1" ]; then
    if [ "$EUID" -eq 0 ]; then
        killall -HUP mDNSResponder 2>/dev/null
    else
        sudo killall -HUP mDNSResponder 2>/dev/null
    fi
    if [ $? -eq 0 ]; then
        ok "已 HUP mDNSResponder（DNS 缓存已刷新）"
    else
        info "mDNSResponder 未运行或已退出，跳过（不影响恢复）。"
    fi
else
    warn "无管理员权限，跳过 mDNSResponder 缓存刷新。"
fi

# -----------------------------------------------------------------------------
# 完成与验证提示
# -----------------------------------------------------------------------------
printf '\n=====================================================\n'
printf '  ✅ 紧急恢复流程执行完毕（重复运行无副作用）\n'
printf '=====================================================\n'
cat <<'EOF'
  请按以下方式验证网络是否恢复：
    1. 终端执行：ping -c 3 223.5.5.5       （测连通性）
    2. 终端执行：ping -c 3 www.baidu.com   （测 DNS 解析）
    3. 打开浏览器访问任意网页。
  若仍不通：检查 系统设置 → 网络 → 详细信息 → 代理 是否全部关闭；
  然后可再次双击运行本脚本，或重启电脑。
EOF
exit 0
