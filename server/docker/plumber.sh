#!/bin/sh
# 归途可选出口：按客户端把 10.8.0.0/24 的流量送进 mihomo TUN。
#
# 前提：homing-core 与本容器都使用 host 网络，core 不再做跨容器 NAT，
# 因此宿主机能看到真实的客户端源地址（10.8.0.x），可以按客户端分流：
#   /data/egress-clients 里列出的 IP（每行一个）→ 策略路由到 TUN
#   其它客户端 → 继续走 core 自己的 MASQUERADE / 直连
#
# 1.3.0 起本脚本改为「声明式 reconcile」：
#   - 每 5 秒一轮，把 TUN 路由 / ip rule / iptables / sysctl 收敛到期望状态，
#     不再依赖「配置变化 → 重启」，任何一环被外部改掉都会在下一轮补回来；
#   - 每一轮都写 /data/health/plumb.json 心跳（供 homing-healthd 判定）以及
#     /data/egress-status.json（管理台读，保留旧字段）；
#   - fail-closed：已启用出口但 TUN 不可用 / 规则连续 3 轮未收敛时，给代理
#     客户端加 blackhole 路由，宁可断网也不让流量从 core 的默认路由泄漏出去；
#     恢复后自动删除；
#   - 退出（TERM）时先置 STOP 让循环尽快结束，再全量清理规则（最多等 5s）。
#
# 只做 IPv4；IPv6 保持 home 侧直连（mihomo TUN 当前 IPv4-only）。
# POSIX sh / busybox ash 语法，不使用 bash 数组等扩展。
set -u

# ---------- 路径与常量（env 可覆盖） ----------
CONFIG_FILE="${EGRESS_CONFIG:-/data/egress.env}"
STATUS_FILE="${EGRESS_STATUS:-/data/egress-status.json}"
HEALTH_DIR="${HOMING_HEALTH_DIR:-/data/health}"
HEALTH_FILE="$HEALTH_DIR/plumb.json"
LEGACY_MARK="${MIHOMO_MARK:-0x2024}"
COMMENT="homing-mihomo"

# 环境变量里的默认值（egress.env 里没写的键才会用到）
ENV_INTERVAL="${PLUMB_INTERVAL:-5}"
ENV_CLIENTS_FILE="${EGRESS_CLIENTS_FILE:-/data/egress-clients}"
ENV_CLIENT_NET="${CLIENT_NET:-10.8.0.0/24}"
ENV_LAN_CIDRS="${LAN_CIDRS:-10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16}"
ENV_TUN="${MIHOMO_TUN:-mihomo-gw}"
ENV_TABLE="${MIHOMO_TABLE:-100}"
ENV_MODE="${EGRESS_MODE:-tun}"
ENV_ENABLED="${EGRESS_ENABLED:-0}"
ENV_DNS_PORT="${EGRESS_DNS_PORT:-0}"
ENV_DNS_LISTEN="${EGRESS_DNS_LISTEN:-}"
FIXED_TUN_SRC="${MIHOMO_TUN_SRC:-}"

# ---------- 运行时状态 ----------
STOP=0
MAIN_PID=$$
EGRESS_ENABLED=0
EGRESS_MODE=tun
MIHOMO_TUN=mihomo-gw
MIHOMO_TABLE=100
CLIENT_NET=10.8.0.0/24
CLIENTS_FILE="$ENV_CLIENTS_FILE"
LAN_CIDRS="$ENV_LAN_CIDRS"
EGRESS_DNS_LISTEN=""
EGRESS_DNS_PORT=0
TUN="$ENV_TUN"
TABLE="$ENV_TABLE"
BH_TABLE=$((TABLE + 1))
DNS_PORT=0
INTERVAL="$ENV_INTERVAL"

GEN=""           # 当前生效配置的内容哈希
TUN_SRC=""       # SNAT 源地址（每轮重算）
TUN_READY=0
APPLIED=0
CLEANED=0        # 1 表示规则已确认清理干净
CLIENT_IPS=""    # 期望代理的客户端（按空格分隔、已去重排序）
CLIENT_COUNT=0
FAIL_ROUNDS=0
BLACKHOLE_ON=0
CHECKS_ROUTE=0
CHECKS_RULES=0
CHECKS_SNAT=0
CHECKS_FORWARD=0
SYSCTL_ERR=""
SYSCTL_WARN=""
LAST_ERROR=""
LAST_LOGGED_ERROR=""
LAST_LOGGED_FATAL=""
OLD_RP=""
CLIENT_RULE_LOG_SIG=""
DNS_RULE_LOG_SIG=""
RUN_LOG_PREFIX="homing-egress"

log() { printf '[%s] %s\n' "$RUN_LOG_PREFIX" "$*"; }

# ---------- 小工具 ----------
now_rfc3339() { date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date 2>/dev/null || printf 'unknown'; }

bool_str() { if [ "$1" = "1" ]; then printf 'true'; else printf 'false'; fi; }

# 把任意文本压成能塞进 JSON 字符串的一行（去掉引号/反斜杠/换行）。
json_escape() { printf '%s' "$1" | tr -d '\r\n' | sed 's/[\\"]//g'; }

# 判断空格分隔列表 $2 里是否包含元素 $1。
list_has() {
  case " $2 " in
    *" $1 "*) return 0 ;;
  esac
  return 1
}

# 文件内容哈希：优先 sha256sum；没有则 md5sum；都没有就退化为 mtime+size。
# 配置变化检测一律用内容哈希（mtime 在同秒内多次写入时会漏检）。
hash_file() {
  local f="$1" out=""
  if [ ! -f "$f" ]; then
    printf ''
    return 0
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    out="$(sha256sum "$f" 2>/dev/null)"
    out="${out%% *}"
  elif command -v md5sum >/dev/null 2>&1; then
    out="$(md5sum "$f" 2>/dev/null)"
    out="md5:${out%% *}"
  fi
  if [ -z "$out" ]; then
    out="mtime:$(stat -c '%Y:%s' "$f" 2>/dev/null || printf '0:0')"
  fi
  printf '%s' "$out"
}

# sh 语法检查（配置由 shell source，先校验避免半截文件把进程带崩）。
shell_file_ok() {
  [ -f "$1" ] || return 0
  sh -n "$1" >/dev/null 2>&1
}

# 可中断睡眠：1s 一段，收到 TERM 后最多 1s 就会返回（整体 ≤5s 内退出）。
sleep_interruptible() {
  local left="${1:-1}"
  case "$left" in
    ''|*[!0-9]*) left=1 ;;
  esac
  while [ "$left" -gt 0 ] && [ "$STOP" = "0" ]; do
    sleep 1
    left=$((left - 1))
  done
}

# ---------- 配置加载 ----------
reset_config_defaults() {
  EGRESS_ENABLED="$ENV_ENABLED"
  EGRESS_MODE="$ENV_MODE"
  MIHOMO_TUN="$ENV_TUN"
  MIHOMO_TABLE="$ENV_TABLE"
  CLIENT_NET="$ENV_CLIENT_NET"
  LAN_CIDRS="$ENV_LAN_CIDRS"
  EGRESS_DNS_LISTEN="$ENV_DNS_LISTEN"
  EGRESS_DNS_PORT="$ENV_DNS_PORT"
  CLIENTS_FILE="$ENV_CLIENTS_FILE"
  INTERVAL="$ENV_INTERVAL"
  EGRESS_CLIENTS_FILE=""
  PLUMB_INTERVAL=""
}

load_config() {
  reset_config_defaults
  if [ -f "$CONFIG_FILE" ]; then
    if shell_file_ok "$CONFIG_FILE"; then
      # shellcheck disable=SC1090
      . "$CONFIG_FILE" 2>/dev/null || true
    else
      log "出口配置语法错误，本次沿用默认值: $CONFIG_FILE"
    fi
  fi

  # 字段容错：配置可能被手工改坏，宁可回落到安全默认值也不要把 ip 命令参数搞崩。
  case "$MIHOMO_TUN" in
    ''|*[!A-Za-z0-9_.-]*) MIHOMO_TUN="$ENV_TUN" ;;
  esac
  [ "${#MIHOMO_TUN}" -le 15 ] || MIHOMO_TUN="$ENV_TUN"
  case "$MIHOMO_TABLE" in
    ''|*[!0-9]*) MIHOMO_TABLE=100 ;;
  esac
  [ "$MIHOMO_TABLE" -ge 1 ] 2>/dev/null || MIHOMO_TABLE=100
  [ "$MIHOMO_TABLE" -le 252 ] 2>/dev/null || MIHOMO_TABLE=100
  case "$EGRESS_DNS_PORT" in
    ''|*[!0-9]*) EGRESS_DNS_PORT=0 ;;
  esac
  [ "$EGRESS_DNS_PORT" -ge 0 ] 2>/dev/null || EGRESS_DNS_PORT=0
  [ "$EGRESS_DNS_PORT" -le 65535 ] 2>/dev/null || EGRESS_DNS_PORT=0
  case "$PLUMB_INTERVAL" in
    ''|*[!0-9]*) INTERVAL="$ENV_INTERVAL" ;;
    *) INTERVAL="$PLUMB_INTERVAL" ;;
  esac
  [ "$INTERVAL" -ge 1 ] 2>/dev/null || INTERVAL=5
  [ "$INTERVAL" -le 300 ] 2>/dev/null || INTERVAL=5

  case "$EGRESS_ENABLED" in
    1|true|TRUE|yes|on) EGRESS_ENABLED=1 ;;
    *) EGRESS_ENABLED=0 ;;
  esac
  case "$EGRESS_MODE" in
    remote) EGRESS_MODE=remote ;;
    *) EGRESS_MODE=tun ;;
  esac
  [ -n "$MIHOMO_TUN" ] || MIHOMO_TUN="$ENV_TUN"
  [ -n "$CLIENT_NET" ] || CLIENT_NET="$ENV_CLIENT_NET"
  [ -n "$LAN_CIDRS" ] || LAN_CIDRS="$ENV_LAN_CIDRS"
  CLIENTS_FILE="${EGRESS_CLIENTS_FILE:-$ENV_CLIENTS_FILE}"
  [ -n "$CLIENTS_FILE" ] || CLIENTS_FILE="$ENV_CLIENTS_FILE"
  EGRESS_DNS_LISTEN="${EGRESS_DNS_LISTEN:-}"

  TUN="$MIHOMO_TUN"
  TABLE="$MIHOMO_TABLE"
  BH_TABLE=$((TABLE + 1))
  # 只有 remote 模式才有本机 DNS；tun 模式的 DNS 由宿主机 mihomo 自己处理。
  if [ "$EGRESS_MODE" = "remote" ]; then
    DNS_PORT="$EGRESS_DNS_PORT"
  else
    DNS_PORT=0
  fi
  if [ "$DNS_PORT" -lt 1 ] 2>/dev/null; then
    DNS_PORT=0
  fi
}

# 配置内容变化时热加载：先按旧配置清理，再重新读文件（runner 重启之外的第二道保险）。
reload_config_if_changed() {
  local h
  h="$(hash_file "$CONFIG_FILE")"
  [ "$h" = "$GEN" ] && return 0
  GEN="$h"
  log "检测到出口配置内容变化，重新加载: $CONFIG_FILE"
  cleanup_all
  load_config
  TUN_SRC=""
  FAIL_ROUNDS=0
  CLEANED=1
  LAST_ERROR=""
  LAST_LOGGED_ERROR=""
  log "出口配置已生效: enabled=$EGRESS_ENABLED mode=$EGRESS_MODE tun=$TUN table=$TABLE dnsPort=$DNS_PORT"
  return 0
}

# ---------- TUN 判定 ----------
tun_link_up() { ip link show dev "$TUN" 2>/dev/null | grep -q '<[^>]*UP'; }
tun_has_ipv4() { ip -4 addr show dev "$TUN" 2>/dev/null | grep -q 'inet '; }
tun_ready() { tun_link_up && tun_has_ipv4; }

# mihomo 的 TUN 栈只接受源地址在 TUN 子网内的包；客户端源地址必须
# SNAT 成 TUN 对端地址（TUN 自身地址 +1），否则包进了 TUN 但 mihomo 不处理。
tun_source_ip() {
  if [ -n "$FIXED_TUN_SRC" ]; then
    printf '%s' "$FIXED_TUN_SRC"
    return 0
  fi
  ip -4 addr show dev "$TUN" 2>/dev/null | awk '
    /inet / {
      split($2, a, "/");
      split(a[1], o, ".");
      o[4] = o[4] + 1;
      printf "%s.%s.%s.%d", o[1], o[2], o[3], o[4];
      exit
    }'
}

tun_src_valid() {
  case "$1" in
    ''|*[!0-9.]*) return 1 ;;
  esac
  # 必须是四段 IPv4
  printf '%s\n' "$1" | awk -F. 'NF==4 && $1>=0 && $1<=255 && $2>=0 && $2<=255 && $3>=0 && $3<=255 && $4>=0 && $4<=255 {ok=1} END {exit ok?0:1}'
}

# ---------- ip rule / iptables 幂等封装 ----------
rule_has() { ip -4 rule show 2>/dev/null | grep -F -- "$1" >/dev/null 2>&1; }

rule_add() {
  local spec="$1"
  shift
  rule_has "$spec" && return 0
  ip -4 rule add "$@" 2>/dev/null || true
  rule_has "$spec"
}

rule_del_all() {
  local spec="$1" n=0
  shift
  while [ "$n" -lt 8 ] && rule_has "$spec"; do
    ip -4 rule del "$@" 2>/dev/null || break
    n=$((n + 1))
  done
}

# 读某个路由表里「from <IPv4>」的规则源集合（space 分隔、排序去重）。
actual_from_table() {
  local table="$1"
  ip -4 rule show 2>/dev/null | awk -v t="$table" '
    {
      look = 0; from = "";
      for (i = 1; i <= NF; i++) {
        if ($i == "lookup" && $(i+1) == t) look = 1;
        if ($i == "from") from = $(i+1);
      }
      if (!look || from == "") next;
      if (from ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) print from;
    }' | sort -u | tr '\n' ' '
}

# 删除某个路由表里的全部 ip rule（本程序专用的 table，可以整体清）。
del_all_rules_in_table() {
  local table="$1"
  ip -4 rule show 2>/dev/null | awk -v t="$table" '
    {
      look = 0;
      for (i = 1; i <= NF; i++) if ($i == "lookup" && $(i+1) == t) look = 1;
      if (!look) next;
      sub(/^[0-9]+:[[:space:]]*/, "");
      print;
    }' | {
    n=0
    while [ "$n" -lt 64 ] && IFS= read -r spec; do
      [ -n "$spec" ] || continue
      # shellcheck disable=SC2086
      set -- $spec
      ip -4 rule del "$@" 2>/dev/null || true
      n=$((n + 1))
    done
  }
}

# 删除某个路由表里指定源 IP 的规则（可能有多条，循环到没有为止）。
rule_del_from_table() {
  local table="$1" ip="$2" n=0
  while [ "$n" -lt 8 ]; do
    ip -4 rule show 2>/dev/null | grep -F -- "from $ip lookup $table" >/dev/null 2>&1 || break
    ip -4 rule del from "$ip" lookup "$table" 2>/dev/null || break
    n=$((n + 1))
  done
}

ipt_has() { iptables -w "$@" >/dev/null 2>&1; }

ipt_del_all() {
  local n=0
  while [ "$n" -lt 8 ] && iptables -w "$@" >/dev/null 2>&1; do
    n=$((n + 1))
  done
}

# 输出某张表某个链里带指定 comment 的规则原文（-A 开头）。
ipt_lines_with_comment() {
  local table="$1" chain="$2" comment="$3"
  iptables -w -t "$table" -S "$chain" 2>/dev/null | grep -F -- "$comment" || true
}

# 把 iptables -S 输出的 -A 行改成 -D 并执行（用来删除无法精确重建的旧规则）。
del_ipt_line() {
  local table="$1" chain="$2" line="$3" del
  del="$(printf '%s' "$line" | sed "s/^-A $chain /-D $chain /")"
  # shellcheck disable=SC2086
  eval "iptables -w -t $table $del" 2>/dev/null || true
}

del_ipt_lines() {
  local table="$1" chain="$2" comment="$3" line
  ipt_lines_with_comment "$table" "$chain" "$comment" | while IFS= read -r line; do
    [ -n "$line" ] || continue
    del_ipt_line "$table" "$chain" "$line"
  done
}

# ---------- 客户端列表与 DNS 规则 ----------
read_clients() {
  [ -f "$CLIENTS_FILE" ] || { printf ''; return 0; }
  awk '
    { sub(/#.*/, ""); gsub(/[ \t\r]/, "") }
    /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { print }
  ' "$CLIENTS_FILE" 2>/dev/null | sort -u | tr '\n' ' '
}

# 从 iptables -S 规则原文里解析出 ip:proto:to-ports（DNS 重定向规则的三元组）。
dns_rule_key() {
  printf '%s\n' "$1" | awk '{
    ip = ""; proto = ""; port = "";
    for (i = 1; i <= NF; i++) {
      if ($i == "-s") { ip = $(i+1); sub(/\/32$/, "", ip); }
      else if ($i == "-p") proto = $(i+1);
      else if ($i == "--to-ports") port = $(i+1);
    }
    if (ip != "" && proto != "" && port != "") print ip ":" proto ":" port;
  }'
}

desired_dns_keys() {
  local ip proto
  if [ "$DNS_PORT" = "0" ] || [ -z "$CLIENT_IPS" ]; then
    printf ''
    return 0
  fi
  for ip in $CLIENT_IPS; do
    for proto in udp tcp; do
      printf '%s:%s:%s\n' "$ip" "$proto" "$DNS_PORT"
    done
  done | sort -u | tr '\n' ' '
}

actual_dns_keys() {
  ipt_lines_with_comment nat PREROUTING "$COMMENT-dns" | while IFS= read -r line; do
    [ -n "$line" ] || continue
    dns_rule_key "$line"
  done | sort -u | tr '\n' ' '
}

# DNS REDIRECT：期望集合 vs 实际集合，删多余/旧端口规则、补缺失规则（只动本程序 comment）。
sync_dns_rules() {
  local desired actual line key ip proto
  desired="$(desired_dns_keys)"
  actual="$(actual_dns_keys)"
  [ "$actual" = "$desired" ] && return 0

  if [ "$actual|$desired" != "$DNS_RULE_LOG_SIG" ]; then
    log "收敛 DNS 重定向规则（dnsPort=$DNS_PORT）"
    DNS_RULE_LOG_SIG="$actual|$desired"
  fi

  ipt_lines_with_comment nat PREROUTING "$COMMENT-dns" | while IFS= read -r line; do
    [ -n "$line" ] || continue
    key="$(dns_rule_key "$line")"
    [ -n "$key" ] || continue
    list_has "$key" "$desired" && continue
    del_ipt_line nat PREROUTING "$line"
  done

  if [ "$DNS_PORT" = "0" ]; then
    return 0
  fi
  for ip in $CLIENT_IPS; do
    for proto in udp tcp; do
      ipt_has -t nat -C PREROUTING -s "$ip" -p "$proto" --dport 53 \
        -m comment --comment "$COMMENT-dns" -j REDIRECT --to-ports "$DNS_PORT" && continue
      iptables -w -t nat -I PREROUTING 1 -s "$ip" -p "$proto" --dport 53 \
        -m comment --comment "$COMMENT-dns" -j REDIRECT --to-ports "$DNS_PORT" 2>/dev/null || true
    done
  done
  return 0
}

# 客户端 ip rule：期望 vs 实际（仅本程序 table），补缺删余。
sync_client_rules() {
  local actual desired ip
  desired="$CLIENT_IPS"
  actual="$(actual_from_table "$TABLE")"
  [ "$actual" = "$desired" ] || {
    if [ "$desired|$actual" != "$CLIENT_RULE_LOG_SIG" ]; then
      log "收敛客户端策略路由（期望 ${CLIENT_COUNT} 台，实际 ${actual:-无}）"
      CLIENT_RULE_LOG_SIG="$desired|$actual"
    fi
    for ip in $actual; do
      list_has "$ip" "$desired" && continue
      rule_del_from_table "$TABLE" "$ip"
    done
    for ip in $desired; do
      list_has "$ip" "$actual" && continue
      ip -4 rule add from "$ip" lookup "$TABLE" pref 100 2>/dev/null || true
    done
  }
  sync_dns_rules
}

# ---------- base 规则 / sysctl ----------
ensure_base_rules() {
  local cidr
  # table 默认路由：TUN 重建后内核会把旧路由删掉，这里每轮确认。
  if ! ip -4 route show table "$TABLE" 2>/dev/null | grep -q "default dev $TUN"; then
    ip -4 route replace default dev "$TUN" table "$TABLE" 2>/dev/null || true
  fi

  # 隧道自身网段（10.8.0.0/24）必须直连，不能送进 TUN，
  # 否则客户端连 10.8.0.1 / 访问其它客户端都会被代理掉。
  rule_add "to $CLIENT_NET lookup main" to "$CLIENT_NET" lookup main pref 85

  # 私网/局域网直连，不进 mihomo（所有客户端通用）。
  for cidr in $(printf '%s' "$LAN_CIDRS" | tr ',' ' '); do
    [ -n "$cidr" ] || continue
    rule_add "to $cidr lookup main" to "$cidr" lookup main pref 90
  done
}

# SNAT：TUN_SRC 变化时删掉旧 SNAT 再按新源地址重加。
ensure_snat() {
  if [ -n "$TUN_SRC" ]; then
    ipt_has -t nat -C POSTROUTING -s "$CLIENT_NET" -o "$TUN" \
      -m comment --comment "$COMMENT-snat" -j SNAT --to-source "$TUN_SRC" && return 0
    del_ipt_lines nat POSTROUTING "$COMMENT-snat"
    iptables -w -t nat -I POSTROUTING 1 -s "$CLIENT_NET" -o "$TUN" \
      -m comment --comment "$COMMENT-snat" -j SNAT --to-source "$TUN_SRC" 2>/dev/null || true
  else
    del_ipt_lines nat POSTROUTING "$COMMENT-snat"
  fi
  return 0
}

ensure_forward() {
  ipt_has -C FORWARD -s "$CLIENT_NET" -o "$TUN" -m comment --comment "$COMMENT" -j ACCEPT \
    || iptables -w -I FORWARD 1 -s "$CLIENT_NET" -o "$TUN" -m comment --comment "$COMMENT" -j ACCEPT 2>/dev/null || true
  ipt_has -C FORWARD -d "$CLIENT_NET" -i "$TUN" -m comment --comment "$COMMENT" -j ACCEPT \
    || iptables -w -I FORWARD 1 -d "$CLIENT_NET" -i "$TUN" -m comment --comment "$COMMENT" -j ACCEPT 2>/dev/null || true
}

# sysctl：只在当前值不对时才写；写失败记录原因，由调用方做状态变化去重日志。
# 注意：容器内 /proc/sys 通常是只读挂载（即使 root 也写不进去），
# 因此 rp_filter 写入失败只算“提示”，不能把整个出口判为失败；
# 只有当 ip_forward 实际值确实不是 1（转发未开启）时才算致命。
ensure_sysctl() {
  local v rp_path rp v2
  SYSCTL_ERR=""
  SYSCTL_WARN=""
  v="$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || printf '')"
  if [ "$v" != "1" ]; then
    if ! { echo 1 > /proc/sys/net/ipv4/ip_forward; } 2>/dev/null; then
      v2="$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || printf '')"
      if [ "$v2" != "1" ]; then
        SYSCTL_ERR="ip_forward 未开启且容器内写入失败，请在宿主机执行: sysctl -w net.ipv4.ip_forward=1"
      else
        SYSCTL_WARN="ip_forward 写入失败（当前已为 1，忽略）"
      fi
    fi
  fi

  rp_path="/proc/sys/net/ipv4/conf/$TUN/rp_filter"
  if [ -e "$rp_path" ]; then
    rp="$(cat "$rp_path" 2>/dev/null || printf '')"
    if [ -z "$OLD_RP" ] && [ -n "$rp" ]; then
      OLD_RP="$rp"
    fi
    if [ "$rp" != "0" ]; then
      if ! { echo 0 > "$rp_path"; } 2>/dev/null; then
        SYSCTL_WARN="${SYSCTL_WARN:+$SYSCTL_WARN；}rp_filter 写入失败（宿主 /proc/sys 只读；如代理异常请在宿主机执行 sysctl -w net.ipv4.conf.$TUN.rp_filter=0）"
      fi
    fi
  fi
}

rp_filter_ok() {
  local p="/proc/sys/net/ipv4/conf/$TUN/rp_filter" v
  [ -e "$p" ] || return 0
  [ -w "$p" ] || return 0
  v="$(cat "$p" 2>/dev/null || printf '')"
  [ "$v" = "0" ]
}

# ---------- 校验 ----------
verify_state() {
  local cidr
  CHECKS_ROUTE=0
  CHECKS_RULES=0
  CHECKS_SNAT=0
  CHECKS_FORWARD=0

  if [ "$TUN_READY" = "1" ] \
    && ip -4 route show table "$TABLE" 2>/dev/null | grep -q "default dev $TUN" \
    && rule_has "to $CLIENT_NET lookup main"; then
    CHECKS_ROUTE=1
    for cidr in $(printf '%s' "$LAN_CIDRS" | tr ',' ' '); do
      [ -n "$cidr" ] || continue
      if ! rule_has "to $cidr lookup main"; then
        CHECKS_ROUTE=0
        break
      fi
    done
  fi

  if [ "$(actual_from_table "$TABLE")" = "$CLIENT_IPS" ] \
    && [ "$(actual_dns_keys)" = "$(desired_dns_keys)" ]; then
    CHECKS_RULES=1
  fi

  if [ -n "$TUN_SRC" ] && ipt_has -t nat -C POSTROUTING -s "$CLIENT_NET" -o "$TUN" \
    -m comment --comment "$COMMENT-snat" -j SNAT --to-source "$TUN_SRC"; then
    CHECKS_SNAT=1
  fi

  if ipt_has -C FORWARD -s "$CLIENT_NET" -o "$TUN" -m comment --comment "$COMMENT" -j ACCEPT \
    && ipt_has -C FORWARD -d "$CLIENT_NET" -i "$TUN" -m comment --comment "$COMMENT" -j ACCEPT \
    && [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || printf '')" = "1" ]; then
    CHECKS_FORWARD=1
  fi
}

# ---------- fail-closed：blackhole ----------
engage_blackhole() {
  local ip actual
  ip -4 route replace blackhole default table "$BH_TABLE" 2>/dev/null || true
  actual="$(actual_from_table "$BH_TABLE")"
  for ip in $CLIENT_IPS; do
    list_has "$ip" "$actual" && continue
    ip -4 rule add from "$ip" lookup "$BH_TABLE" pref 99 2>/dev/null || true
  done
  for ip in $actual; do
    list_has "$ip" "$CLIENT_IPS" && continue
    rule_del_from_table "$BH_TABLE" "$ip"
  done
  if [ "$BLACKHOLE_ON" != "1" ]; then
    log "fail-closed：出口不可用已连续 ${FAIL_ROUNDS} 轮，对 ${CLIENT_COUNT} 台代理客户端加 blackhole（table $BH_TABLE）"
    BLACKHOLE_ON=1
  fi
}

remove_blackhole() {
  local was="$BLACKHOLE_ON"
  # 即使本轮没加过，也检查一次残留（上个进程被 -9 杀掉时可能留下）。
  if [ "$was" != "1" ] && ! ip -4 rule show 2>/dev/null | grep -q "lookup $BH_TABLE"; then
    ip -4 route show table "$BH_TABLE" 2>/dev/null | grep -q '^blackhole' || return 0
  fi
  del_all_rules_in_table "$BH_TABLE"
  ip -4 route del blackhole default table "$BH_TABLE" 2>/dev/null || true
  BLACKHOLE_ON=0
  if [ "$was" = "1" ]; then
    log "出口已恢复，移除客户端 blackhole"
  fi
}

# ---------- 旧版本残留清理 ----------
cleanup_legacy_rules() {
  # 兼容旧版（core 在 bridge 网络时）留下的 mangle mark 规则与 fwmark 规则。
  local line del
  iptables -w -t mangle -S PREROUTING 2>/dev/null | grep -F -- "$COMMENT-wg" | while IFS= read -r line; do
    [ -n "$line" ] || continue
    del="$(printf '%s' "$line" | sed 's/^-A PREROUTING /-D PREROUTING /')"
    # shellcheck disable=SC2086
    eval "iptables -w -t mangle $del" 2>/dev/null || true
  done
  rule_del_all "fwmark $LEGACY_MARK lookup main" fwmark "$LEGACY_MARK" lookup main
}

# ---------- 全量清理 ----------
cleanup_all() {
  local cidr
  # 客户端 ip rule / DNS 重定向
  del_all_rules_in_table "$TABLE"
  del_ipt_lines nat PREROUTING "$COMMENT-dns"

  # base 规则
  rule_del_all "to $CLIENT_NET lookup main" to "$CLIENT_NET" lookup main
  for cidr in $(printf '%s' "$LAN_CIDRS" | tr ',' ' '); do
    [ -n "$cidr" ] || continue
    rule_del_all "to $cidr lookup main" to "$cidr" lookup main
  done
  ip -4 route del default dev "$TUN" table "$TABLE" 2>/dev/null || true

  # SNAT / FORWARD
  del_ipt_lines nat POSTROUTING "$COMMENT-snat"
  ipt_del_all -D FORWARD -d "$CLIENT_NET" -i "$TUN" -m comment --comment "$COMMENT" -j ACCEPT
  ipt_del_all -D FORWARD -s "$CLIENT_NET" -o "$TUN" -m comment --comment "$COMMENT" -j ACCEPT

  # blackhole / 旧版本残留
  del_all_rules_in_table "$BH_TABLE"
  ip -4 route del blackhole default table "$BH_TABLE" 2>/dev/null || true
  BLACKHOLE_ON=0
  cleanup_legacy_rules

  # 还原 rp_filter
  if [ -n "$OLD_RP" ] && [ -e "/proc/sys/net/ipv4/conf/$TUN/rp_filter" ]; then
    { echo "$OLD_RP" > "/proc/sys/net/ipv4/conf/$TUN/rp_filter"; } 2>/dev/null || true
  fi
  OLD_RP=""
  SYSCTL_ERR=""
  SYSCTL_WARN=""

  APPLIED=0
  CLEANED=1
  FAIL_ROUNDS=0
  CLIENT_RULE_LOG_SIG=""
  DNS_RULE_LOG_SIG=""
  return 0
}

# ---------- 心跳 / 状态文件 ----------
ensure_health_dir() {
  [ -d "$HEALTH_DIR" ] || mkdir -p "$HEALTH_DIR" 2>/dev/null || true
}

write_plumb_health() {
  local now ok
  now="$(now_rfc3339)"
  # ok 表示组件功能是否正常：未启用时是健康空闲；启用时要求规则真正收敛。
  ok=0
  if [ "$EGRESS_ENABLED" != "1" ] || [ "$APPLIED" = "1" ]; then
    ok=1
  fi
  ensure_health_dir
  printf '{"component":"plumb","ok":%s,"enabled":%s,"mode":"%s","tun":"%s","tunReady":%s,"applied":%s,"clients":%d,"gen":"%s","pid":%d,"updatedAt":"%s","checks":{"route":%s,"rules":%s,"snat":%s,"forward":%s},"lastError":"%s","tunSrc":"%s"}\n' \
    "$(bool_str "$ok")" "$(bool_str "$EGRESS_ENABLED")" \
    "$EGRESS_MODE" "$TUN" \
    "$(bool_str "$TUN_READY")" "$(bool_str "$APPLIED")" "${CLIENT_COUNT:-0}" \
    "$GEN" "$MAIN_PID" "$now" \
    "$(bool_str "$CHECKS_ROUTE")" "$(bool_str "$CHECKS_RULES")" \
    "$(bool_str "$CHECKS_SNAT")" "$(bool_str "$CHECKS_FORWARD")" \
    "$(json_escape "$LAST_ERROR")" "$TUN_SRC" \
    > "$HEALTH_FILE.tmp" 2>/dev/null \
    && mv -f "$HEALTH_FILE.tmp" "$HEALTH_FILE" 2>/dev/null || true
}

write_egress_status() {
  local now msg
  now="$(now_rfc3339)"
  if [ "$EGRESS_ENABLED" != "1" ]; then
    msg="未启用"
  elif [ "$TUN_READY" != "1" ]; then
    if [ "$BLACKHOLE_ON" = "1" ]; then
      msg="代理出口不可用，已对代理客户端 fail-closed"
    else
      msg="等待 mihomo TUN $TUN 就绪"
    fi
  elif [ "$APPLIED" = "1" ]; then
    msg="策略路由已应用（${CLIENT_COUNT} 台代理客户端）"
  elif [ "$BLACKHOLE_ON" = "1" ]; then
    msg="出口规则未收敛，已对代理客户端 fail-closed"
  else
    msg="出口规则未收敛，正在重试"
  fi
  printf '{"enabled":%d,"mode":"%s","tun":"%s","dnsPort":%d,"clients":%d,"tunReady":%s,"applied":%s,"updatedAt":"%s","message":"%s","gen":"%s","heartbeatAt":"%s","tunSrc":"%s"}\n' \
    "$EGRESS_ENABLED" "$EGRESS_MODE" "$TUN" \
    "${DNS_PORT:-0}" "${CLIENT_COUNT:-0}" \
    "$(bool_str "$TUN_READY")" "$(bool_str "$APPLIED")" \
    "$now" "$(json_escape "$msg")" "$GEN" "$now" \
    "$TUN_SRC" \
    > "$STATUS_FILE.tmp" 2>/dev/null \
    && mv -f "$STATUS_FILE.tmp" "$STATUS_FILE" 2>/dev/null || true
}

write_heartbeats() {
  write_plumb_health
  write_egress_status
}

# 错误状态归一化：只在「错误内容变化」时打印日志，避免每 5s 刷屏。
#  - 致命错误（功能未收敛）用「异常:」；
#  - 仅提示（如容器写不了 /proc/sys）用「提示:」，不影响 ok 判定。
update_error_state() {
  local err="" fatal="" warn=""
  if [ "$EGRESS_ENABLED" = "1" ]; then
    if [ "$TUN_READY" != "1" ]; then
      fatal="TUN $TUN 不可用（不存在/未 UP/无 IPv4）"
    elif [ "$APPLIED" != "1" ]; then
      fatal="出口规则未收敛"
    fi
    if [ -n "$SYSCTL_ERR" ]; then
      fatal="${fatal:+$fatal；}$SYSCTL_ERR"
    fi
    warn="$SYSCTL_WARN"
  fi
  err="$fatal"
  if [ -n "$warn" ]; then
    err="${err:+$err；}$warn"
  fi
  LAST_ERROR="$err"
  if [ "$fatal" != "$LAST_LOGGED_FATAL" ]; then
    if [ -n "$fatal" ]; then
      log "异常: $fatal"
    elif [ -n "$LAST_LOGGED_FATAL" ]; then
      log "已恢复正常"
    fi
    LAST_LOGGED_FATAL="$fatal"
  fi
  if [ -z "$fatal" ] && [ "$err" != "$LAST_LOGGED_ERROR" ] && [ -n "$err" ]; then
    log "提示: $err"
  fi
  LAST_LOGGED_ERROR="$err"
}

# ---------- 单轮 reconcile ----------
reconcile_once() {
  local new_src new_clients

  reload_config_if_changed

  if [ "$EGRESS_ENABLED" != "1" ]; then
    if [ "$CLEANED" != "1" ]; then
      cleanup_all
      log "出口未启用，已清理全部规则"
    fi
    APPLIED=0
    TUN_READY=0
    CLIENT_IPS=""
    CLIENT_COUNT=0
    FAIL_ROUNDS=0
    BLACKHOLE_ON=0
    SYSCTL_ERR=""
    SYSCTL_WARN=""
    update_error_state
    write_heartbeats
    return 0
  fi

  # 1) 期望客户端列表（管理台写 /data/egress-clients，最多 5s 生效）
  new_clients="$(read_clients)"
  if [ "$new_clients" != "$CLIENT_IPS" ]; then
    CLIENT_IPS="$new_clients"
    CLIENT_COUNT="$(printf '%s' "$CLIENT_IPS" | wc -w | tr -d ' ')"
    [ -n "$CLIENT_COUNT" ] || CLIENT_COUNT=0
    log "代理客户端列表变化: ${CLIENT_COUNT} 台"
  fi

  # 2) TUN 就绪判定 + TUN_SRC 每轮重算（TUN 重建后源地址可能变）
  if tun_ready; then
    TUN_READY=1
  else
    TUN_READY=0
  fi
  new_src=""
  if [ "$TUN_READY" = "1" ]; then
    new_src="$(tun_source_ip)"
    tun_src_valid "$new_src" || new_src=""
  fi
  if [ "$new_src" != "$TUN_SRC" ]; then
    if [ -n "$TUN_SRC" ] || [ -n "$new_src" ]; then
      log "TUN 源地址: ${TUN_SRC:-无} -> ${new_src:-无}"
    fi
    TUN_SRC="$new_src"
  fi

  # 3) 声明式收敛（TUN 不可用时不动现有规则，交给 fail-closed 处理）
  if [ "$TUN_READY" = "1" ]; then
    ensure_base_rules
    ensure_snat
    ensure_forward
    ensure_sysctl
    sync_client_rules
    CLEANED=0
  else
    SYSCTL_ERR=""
  fi

  # 4) 全量校验通过才算 applied
  verify_state
  APPLIED=0
  if [ "$EGRESS_ENABLED" = "1" ] && [ "$TUN_READY" = "1" ] \
    && [ "$CHECKS_ROUTE" = "1" ] && [ "$CHECKS_RULES" = "1" ] \
    && [ "$CHECKS_SNAT" = "1" ] && [ "$CHECKS_FORWARD" = "1" ]; then
    APPLIED=1
  fi

  # 5) fail-closed：连续 3 轮没收敛且已启用 → 给代理客户端加 blackhole
  if [ "$APPLIED" = "1" ]; then
    FAIL_ROUNDS=0
    remove_blackhole
  else
    FAIL_ROUNDS=$((FAIL_ROUNDS + 1))
    if [ "$FAIL_ROUNDS" -ge 3 ]; then
      engage_blackhole
    fi
  fi

  update_error_state
  write_heartbeats
  return 0
}

# ---------- 退出清理 ----------
cleanup_and_exit() {
  trap '' INT TERM HUP
  log "收到退出信号，清理出口规则（最多等 5s）"
  # 清理放到后台跑，避免 iptables 等不到 xtables 锁时卡死退出流程。
  (
    cleanup_all
    TUN_READY=0
    APPLIED=0
    LAST_ERROR=""
    LAST_LOGGED_ERROR=""
    LAST_LOGGED_FATAL=""
    SYSCTL_ERR=""
    SYSCTL_WARN=""
    write_heartbeats
  ) &
  local cpid=$! n=0
  while [ "$n" -lt 5 ]; do
    kill -0 "$cpid" 2>/dev/null || break
    sleep 1
    n=$((n + 1))
  done
  if kill -0 "$cpid" 2>/dev/null; then
    log "清理超时，强制退出"
    kill -KILL "$cpid" 2>/dev/null || true
  fi
  exit 0
}

# ---------- 主流程 ----------
trap 'STOP=1' INT TERM

ensure_health_dir
load_config
GEN="$(hash_file "$CONFIG_FILE")"
mkdir -p "$(dirname "$STATUS_FILE")" 2>/dev/null || true

log "启动 reconcile: interval=${INTERVAL}s enabled=$EGRESS_ENABLED mode=$EGRESS_MODE tun=$TUN table=$TABLE blackholeTable=$BH_TABLE dnsPort=$DNS_PORT clientsFile=$CLIENTS_FILE"

# 启动时先按当前配置做一次清理/对齐（disabled 时确保没有残留规则）。
if [ "$EGRESS_ENABLED" != "1" ]; then
  cleanup_all
  log "未启用 mihomo 出口（配置: $CONFIG_FILE）"
fi

while [ "$STOP" = "0" ]; do
  reconcile_once
  sleep_interruptible "$INTERVAL"
done

cleanup_and_exit
