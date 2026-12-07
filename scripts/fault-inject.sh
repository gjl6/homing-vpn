#!/bin/bash
# Homing 1.3.2 自愈故障注入测试
#
# 用途：在网关**宿主机**上以 root 运行，验证「进程崩溃 / 接口漂移 / 规则被清 /
# 组件假死 / 出口 TUN 丢失 / 代理内核被杀 / 端口变更」等场景能否自动恢复。
#
# 用法：
#   sudo CONTAINER=homing ADMIN_USER=admin ADMIN_PASS='你的密码' bash scripts/fault-inject.sh
#
# 可选环境变量：
#   CONTAINER        容器名，默认 homing
#   DATA_DIR         数据目录宿主机路径；不填则从容器挂载自动探测
#   CLIENT_ID        测试用客户端 id；不填取第一个客户端
#   ADMIN_USER/ADMIN_PASS  管理台账号（端口/出口测试需要），默认 admin/admin123
#   REMOTE_PROXY_HOST/PORT  remote 模式测试用的上游代理；不填则跳过该场景
#   CORE_TEST_PORT   端口变更测试用端口，默认 52820
#
# 注意：测试会短暂中断隧道/出口并临时改配置，只建议在测试环境使用；
# 脚本结束会尽量恢复出口配置、客户端代理开关与原隧道端口。
set -u
C="${CONTAINER:-homing}"
BK=/tmp/homing-fault-backup
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-admin123}"
CORE_TEST_PORT="${CORE_TEST_PORT:-52820}"
REMOTE_PROXY_HOST="${REMOTE_PROXY_HOST:-}"
REMOTE_PROXY_PORT="${REMOTE_PROXY_PORT:-7890}"
DATA_DIR="${DATA_DIR:-$(docker inspect "$C" --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' 2>/dev/null)}"
if [ -z "$DATA_DIR" ] || [ ! -d "$DATA_DIR" ]; then
  echo "无法探测容器 $C 的 /data 宿主机路径，请用 DATA_DIR 指定" >&2
  exit 2
fi
[ "$(id -u)" = "0" ] || { echo "请以 root 运行（需要 ip/iptables 权限）" >&2; exit 2; }
docker inspect "$C" >/dev/null 2>&1 || { echo "容器 $C 不存在" >&2; exit 2; }
PASS=0; FAIL=0; SKIP=0; RESULTS=()
log() { printf '\n=== %s ===\n' "$*"; }
ck() { # ck 名称 命令...
  local name="$1"; shift
  if "$@" >/dev/null 2>&1; then PASS=$((PASS+1)); RESULTS+=("PASS  $name"); printf 'PASS  %s\n' "$name"; else FAIL=$((FAIL+1)); RESULTS+=("FAIL  $name"); printf 'FAIL  %s\n' "$name"; fi
}
ckq() { # ckq 名称 bash表达式字符串
  local name="$1"; shift
  if eval "$*"; then PASS=$((PASS+1)); RESULTS+=("PASS  $name"); printf 'PASS  %s\n' "$name"; else FAIL=$((FAIL+1)); RESULTS+=("FAIL  $name"); printf 'FAIL  %s\n' "$name"; fi
}
skip() { SKIP=$((SKIP+1)); RESULTS+=("SKIP  $1"); printf 'SKIP  %s\n' "$1"; }
wait_until() { # wait_until 秒 "命令" [描述]
  local t="$1"; shift; local cmd="$1"; shift || true
  local n=0
  while [ "$n" -lt "$t" ]; do
    if eval "$cmd"; then return 0; fi
    sleep 1; n=$((n+1))
  done
  return 1
}
dexec() { docker exec "$C" sh -c "$1" 2>/dev/null; }
core_readyz() { dexec 'wget -q -T 2 -O /dev/null http://127.0.0.1:51821/readyz'; }
core_status() { dexec 'wget -q -T 2 -O - http://127.0.0.1:51821/api/status'; }
stun_readyz() { dexec 'wget -q -T 2 -O - http://127.0.0.1:51831/readyz'; }
stun_status() { dexec 'wget -q -T 2 -O - http://127.0.0.1:51831/status'; }
stun_ok() { stun_readyz | grep -q '"status":"ok"'; }
stun_has_endpoint() { stun_status | grep -q '"current":{'; }
admin_ok() { dexec 'wget -q -T 2 -O /dev/null http://127.0.0.1:51822/healthz'; }
healthd_ok() { dexec 'wget -q -T 2 -O /dev/null http://127.0.0.1:51825/healthz'; }
healthd_status() { dexec 'wget -q -T 2 -O - http://127.0.0.1:51825/status'; }
healthd_events_has() { # $1=component $2=action
  healthd_status | python3 -c 'import sys,json
d=json.load(sys.stdin)
sys.exit(0 if any(e.get("component")==sys.argv[1] and e.get("action")==sys.argv[2] for e in d.get("events",[])) else 1)' "$1" "$2"
}
plumb_ok() { dexec 'cat /data/health/plumb.json' | grep -q '"ok":true'; }
proxy_ok() { dexec 'cat /data/health/proxy.json' | grep -q '"ok":true'; }
admin_readyz_ok() { dexec 'wget -q -T 2 -O - http://127.0.0.1:51822/readyz' | grep -q '"status":"ok"'; }
stun_endpointfile_match() { local j v4 v6 f fv4 fv6
  j=$(stun_status)
  [ -n "$j" ] || return 1
  v4=$(printf '%s' "$j" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("endpointV4",""))' 2>/dev/null)
  v6=$(printf '%s' "$j" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("endpointV6",""))' 2>/dev/null)
  f=$(dexec 'cat /data/stun/endpoint.json')
  [ -n "$f" ] || return 1
  fv4=$(printf '%s' "$f" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("v4",""))' 2>/dev/null)
  fv6=$(printf '%s' "$f" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("v6",""))' 2>/dev/null)
  # v4/v6 分槽一致才算收敛（1.3.2 起 endpoint.json 与 /status 都按协议族分开）
  [ "$v4" = "$fv4" ] && [ "$v6" = "$fv6" ]
}
proxy_component_ok() { healthd_status | python3 -c 'import sys,json
d=json.load(sys.stdin)
sys.exit(0 if any(c.get("name")=="proxy" and c.get("status")=="ok" for c in d.get("components",[])) else 1)'; }
healthd_all_ok() { healthd_status | python3 -c 'import sys,json
d=json.load(sys.stdin)
sys.exit(0 if d.get("components") and all(c.get("status")=="ok" for c in d["components"]) else 1)'; }
service_ok() { healthd_status | python3 -c 'import sys,json
d=json.load(sys.stdin)
sys.exit(0 if any(c.get("name")==sys.argv[1] and c.get("status")=="ok" for c in d.get("components",[])) else 1)' "$1"; }
core_pid() { dexec 'pidof homing-core' | tr -d '\n'; }
client_ipv4() { curl -s http://127.0.0.1:51821/api/client | python3 -c 'import sys,json
a=json.load(sys.stdin)
cid=int(sys.argv[1])
print([c["ipv4Address"] for c in a if c["id"]==cid][0])' "$CLIENT_ID"; }
rule_has() { ip -4 rule show 2>/dev/null | grep -q "from $1 lookup $2"; }
admin_login() { curl -s -c /tmp/homing-fault-cookie -X POST "http://127.0.0.1:51822/api/login" \
  -H 'Content-Type: application/json' -d "{\"username\":\"$ADMIN_USER\",\"password\":\"$ADMIN_PASS\"}" >/dev/null 2>&1 || true; }

cleanup() {
  log '清理/恢复'
  if [ -n "${ORIGINAL_PORT:-}" ]; then
    CUR_PORT="$(curl -s http://127.0.0.1:51821/api/admin/interface 2>/dev/null | python3 -c 'import sys,json;print(json.load(sys.stdin).get("listenPort",""))' 2>/dev/null)"
    if [ -n "$CUR_PORT" ] && [ "$CUR_PORT" != "$ORIGINAL_PORT" ]; then
      admin_login
      curl -s -b /tmp/homing-fault-cookie -X POST http://127.0.0.1:51822/api/network/port \
        -H 'Content-Type: application/json' -d "{\"port\":$ORIGINAL_PORT}" >/dev/null 2>&1 || true
    fi
  fi
  # 恢复代理出口配置（若备份存在）
  if [ -f "$BK/egress.json" ]; then
    admin_login
    curl -s -b /tmp/homing-fault-cookie -X POST http://127.0.0.1:51822/api/egress -H 'Content-Type: application/json' \
      --data-binary @"$BK/egress.json" >/dev/null 2>&1 || true
    sleep 3
  fi
  [ -f "$BK/egress.env" ] && cp -a "$BK/egress.env" "$DATA_DIR/egress.env" 2>/dev/null || true
  # 恢复/删除测试客户端
  if [ -n "${CLIENT_ID:-}" ]; then
    curl -s -X POST "http://127.0.0.1:51821/api/client/$CLIENT_ID" -H 'Content-Type: application/json' \
      -d '{"proxyEgress":false}' >/dev/null 2>&1 || true
    if [ "${CREATED_CLIENT:-0}" = "1" ]; then
      curl -s -X DELETE "http://127.0.0.1:51821/api/client/$CLIENT_ID" >/dev/null 2>&1 || true
    fi
  fi
  sleep 2
  log '清理完成'
}
trap cleanup EXIT

mkdir -p "$BK"
log '备份配置 / 探测基线'
dexec 'cat /data/egress.json' > "$BK/egress.json" 2>/dev/null || true
dexec 'cat /data/egress.env' > "$BK/egress.env" 2>/dev/null || true
dexec 'cat /data/proxy/config.yaml' > "$BK/proxy-config.yaml" 2>/dev/null || true
dexec 'cat /data/stun/config.json' > "$BK/stun-config.json" 2>/dev/null || true
ORIGINAL_PORT="$(curl -s http://127.0.0.1:51821/api/admin/interface 2>/dev/null | python3 -c 'import sys,json;print(json.load(sys.stdin).get("listenPort",""))' 2>/dev/null)"
[ -n "$ORIGINAL_PORT" ] || { echo '无法读取 core 监听端口' >&2; exit 2; }
if [ -z "${CLIENT_ID:-}" ]; then
  CLIENT_ID="$(curl -s http://127.0.0.1:51821/api/client | python3 -c 'import sys,json
a=json.load(sys.stdin)
print(a[0]["id"] if a else "")' 2>/dev/null)"
fi
CREATED_CLIENT=0
if [ -z "${CLIENT_ID:-}" ]; then
  CLIENT_ID="$(curl -s -X POST http://127.0.0.1:51821/api/client -H 'Content-Type: application/json' \
    -d '{"name":"fault-inject-test"}' | python3 -c 'import sys,json;print(json.load(sys.stdin).get("clientId",""))' 2>/dev/null)"
  CREATED_CLIENT=1
fi
[ -n "${CLIENT_ID:-}" ] || { echo '无法准备测试客户端' >&2; exit 2; }
echo "使用 core 端口 $ORIGINAL_PORT，测试客户端 id=$CLIENT_ID（新建=$CREATED_CLIENT）"

log '等待基线就绪'
wait_until 90 'plumb_ok && stun_ok && core_readyz' || true

# ---------------- T01 stun 进程被 kill -9 ----------------
log 'T01 stun 崩溃自愈'
BEFORE_EV=$(healthd_status | grep -c '"component":"stun"' || true)
dexec 'pkill -9 gateway-stun' || true
ckq 'stun 被 kill -9 后 readyz 恢复 ok' 'wait_until 90 "stun_ok"'
ckq 'stun 重新发现公网端点' 'wait_until 60 "stun_has_endpoint"'
ckq 'stun 恢复后 healthd 判定为 ok' 'wait_until 60 "service_ok stun"'

# ---------------- T02 admin 崩溃 ----------------
log 'T02 admin 崩溃自愈'
dexec 'pkill -9 gateway-admin' || true
ckq 'admin 被 kill -9 后 healthz 恢复' 'wait_until 30 "admin_ok"'
ckq 'admin 恢复后 healthd 判定为 ok' 'wait_until 60 "service_ok admin"'

# ---------------- T03 接口漂移 ----------------
log 'T03 隧道接口被删除'
ip link del homing0 2>/dev/null || true
ckq 'homing0 自动重建并恢复地址' 'wait_until 40 "ip -4 addr show homing0 2>/dev/null | grep -q \"10.8.0.1\" && core_readyz"'
ckq 'peer 配置自动恢复（peersWithStats>=2）' 'wait_until 40 "core_status | grep -q \"\\\"peersWithStats\\\":2\""'

# ---------------- T04 iptables 规则被清 ----------------
log 'T04 core iptables 规则被删除'
iptables -w -S 2>/dev/null | grep 'homing-core' | sed 's/^-A /-D /' | while read -r line; do
  iptables -w $line 2>/dev/null || true
done
ip6tables -w -S 2>/dev/null | grep 'homing-core' | sed 's/^-A /-D /' | while read -r line; do
  ip6tables -w $line 2>/dev/null || true
done
nat_rule_count() {
  local n4 n4n n6 n6n
  n4=$(iptables -w -S 2>/dev/null | grep -c homing-core)
  n4n=$(iptables -w -t nat -S 2>/dev/null | grep -c homing-core)
  n6=$(ip6tables -w -S 2>/dev/null | grep -c homing-core)
  n6n=$(ip6tables -w -t nat -S 2>/dev/null | grep -c homing-core)
  echo $((n4 + n4n + n6 + n6n))
}
ckq 'core NAT/FORWARD 规则自动补回（>=7 条）' 'wait_until 30 "[ \"\$(nat_rule_count)\" -ge 7 ] && core_readyz"'

# ---------------- T05 core SIGSTOP 假死 ----------------
log 'T05 core 假死（SIGSTOP）'
PID1=$(core_pid)
dexec 'pkill -STOP homing-core' || true
ckq 'healthd 重新拉起 core' 'wait_until 150 "P2=\$(core_pid); [ -n \"\$P2\" ] && [ \"\$P2\" != \"$PID1\" ] && core_readyz"'
ckq 'healthd 记录 core 重启事件' 'wait_until 60 "healthd_events_has core restart"'

# ---------------- T06 plumber 客户端规则漂移 ----------------
log 'T06 代理客户端规则被清'
IPX=$(client_ipv4); echo "测试客户端 ipv4=$IPX"
curl -s -X POST "http://127.0.0.1:51821/api/client/$CLIENT_ID" -H 'Content-Type: application/json' -d '{"proxyEgress":true}' >/dev/null
ckq "plumber 为客户端 $IPX 建立 ip rule" "wait_until 90 \"rule_has $IPX 100\""
ip -4 rule del from "$IPX" lookup 100 2>/dev/null || true
ckq "外部删除后 plumber 自动补回 ip rule" "wait_until 30 \"rule_has $IPX 100\""
# 再删一次 FORWARD/SNAT 规则
iptables -w -S FORWARD 2>/dev/null | grep 'homing-mihomo' | sed 's/^-A /-D /' | while read -r line; do iptables -w $line 2>/dev/null || true; done
iptables -w -t nat -S POSTROUTING 2>/dev/null | grep 'homing-mihomo-snat' | sed 's/^-A /-D /' | while read -r line; do iptables -w -t nat $line 2>/dev/null || true; done
ckq 'plumber 自动补回 FORWARD/SNAT 规则' 'wait_until 30 "iptables -w -S FORWARD 2>/dev/null | grep -q homing-mihomo && iptables -w -t nat -S POSTROUTING 2>/dev/null | grep -q homing-mihomo-snat && plumb_ok"'

# ---------------- T07 fail-closed ----------------
log 'T07 出口 TUN 丢失时 fail-closed'
cp -a "$DATA_DIR/egress.env" "$BK/egress.env.cur" 2>/dev/null || true
sed -i 's/^MIHOMO_TUN=.*/MIHOMO_TUN=nosuchtun0/' "$DATA_DIR/egress.env"
ckq 'TUN 缺失 3 轮后对代理客户端加 blackhole(table 101)' "wait_until 90 \"rule_has $IPX 101\""
cp -a "$BK/egress.env.cur" "$DATA_DIR/egress.env" 2>/dev/null || true
ckq 'TUN 恢复后 blackhole 自动移除、规则恢复' "wait_until 90 \"! rule_has $IPX 101 && rule_has $IPX 100 && plumb_ok\""

# ---------------- T08 mihomo 进程被杀（remote 模式） ----------------
RAN_REMOTE=0
if [ -n "$REMOTE_PROXY_HOST" ]; then
  log 'T08 remote 模式 mihomo 被 kill -9'
  admin_login
  REMOTE_JSON="{\"enabled\":true,\"mode\":\"remote\",\"tun\":\"homing-proxy\",\"table\":100,\"clientNet\":\"10.8.0.0/24\",\"proxyType\":\"socks5\",\"proxyHost\":\"$REMOTE_PROXY_HOST\",\"proxyPort\":$REMOTE_PROXY_PORT,\"dnsListen\":\"0.0.0.0:1053\",\"dnsServer\":\"223.5.5.5,119.29.29.29\",\"fakeIp\":true}"
  curl -s -b /tmp/homing-fault-cookie -X POST http://127.0.0.1:51822/api/egress -H 'Content-Type: application/json' -d "$REMOTE_JSON" >/tmp/homing-fault-egress-resp.json 2>&1 || true
  ckq 'remote 模式 mihomo 启动且 proxy 心跳 ok' 'wait_until 60 "proxy_ok && ip link show homing-proxy >/dev/null 2>&1"'
  RAN_REMOTE=1
  MPID1=$(dexec 'pidof mihomo' | tr -d '\n')
  dexec 'pkill -9 mihomo' || true
  ckq 'proxy-runner 自动重启 mihomo 并恢复 ok' 'wait_until 60 "MP=\$(dexec \"pidof mihomo\"); [ -n \"\$MP\" ] && [ \"\$MP\" != \"$MPID1\" ] && proxy_ok"'
  ckq 'healthd 未误判 remote 代理' 'wait_until 30 proxy_component_ok'
else
  skip 'remote 模式 mihomo 测试（未设置 REMOTE_PROXY_HOST）'
fi

# ---------------- T09 恢复 tun 模式 ----------------
if [ "$RAN_REMOTE" = "1" ]; then
  log 'T09 恢复 tun 模式'
  admin_login
  curl -s -b /tmp/homing-fault-cookie -X POST http://127.0.0.1:51822/api/egress -H 'Content-Type: application/json' --data-binary @"$BK/egress.json" >/dev/null 2>&1 || true
  ckq '恢复 tun 模式后 plumber ok' 'wait_until 90 "plumb_ok"'
else
  skip '恢复 tun 模式（未做 remote 测试）'
fi

# ---------------- T10 healthd 崩溃 ----------------
log 'T10 healthd 进程被 kill -9'
dexec 'pkill -9 homing-healthd' || true
ckq 'healthd 被 runit 拉起并恢复 /status' 'wait_until 30 "healthd_ok"'
ckq 'healthd 重启后事件历史不丢失（含 core restart）' 'wait_until 30 "healthd_events_has core restart"'

# ---------------- T11 admin 自愈对账：stun target 漂移 ----------------
log 'T11 admin 自愈循环修复 stun target 漂移'
if [ "$ORIGINAL_PORT" = "51999" ]; then BAD_PORT=51998; else BAD_PORT=51999; fi
dexec "python3 -c \"import json;p='/data/stun/config.json';d=json.load(open(p));d['target']='127.0.0.1:$BAD_PORT';json.dump(d,open(p,'w'),ensure_ascii=False,indent=2)\"" 2>/dev/null \
  || dexec "sed -i 's#127.0.0.1:$ORIGINAL_PORT#127.0.0.1:$BAD_PORT#g' /data/stun/config.json" || true
ckq 'admin 在 60s 内把 stun target 纠正回 core 端口' "wait_until 60 \"dexec 'cat /data/stun/config.json' | grep -q '127.0.0.1:$ORIGINAL_PORT'\""

# ---------------- T12 admin 假死（SIGSTOP） ----------------
log 'T12 admin 假死（SIGSTOP）'
APID1=$(dexec 'pidof gateway-admin' | tr -d '\n')
dexec 'pkill -STOP gateway-admin' || true
ckq 'healthd 在 120s 内重启卡死的 admin' 'wait_until 120 "P=\$(dexec \"pidof gateway-admin\"); [ -n \"\$P\" ] && [ \"\$P\" != \"$APID1\" ] && admin_ok"'

# ---------------- T13 隧道端口变更编排 ----------------
log "T13 修改隧道端口 $ORIGINAL_PORT→$CORE_TEST_PORT→$ORIGINAL_PORT"
admin_login
curl -s -b /tmp/homing-fault-cookie -X POST http://127.0.0.1:51822/api/network/port -H 'Content-Type: application/json' -d "{\"port\":$CORE_TEST_PORT}" >/tmp/port-change-1.json 2>&1 || true
ckq "core 监听端口切到 $CORE_TEST_PORT" "wait_until 60 \"curl -s http://127.0.0.1:51821/api/admin/interface | grep -q \\\"$CORE_TEST_PORT\\\"\""
ckq "stun target 跟随到 $CORE_TEST_PORT" "wait_until 60 \"stun_status | grep -q '127.0.0.1:$CORE_TEST_PORT'\""
ckq 'stun 在新端口下重新发现端点' 'wait_until 120 "stun_ok && stun_has_endpoint"'
curl -s -b /tmp/homing-fault-cookie -X POST http://127.0.0.1:51822/api/network/port -H 'Content-Type: application/json' -d "{\"port\":$ORIGINAL_PORT}" >/dev/null 2>&1 || true
ckq "端口恢复 $ORIGINAL_PORT 后 core/stun target 一致" "wait_until 60 \"curl -s http://127.0.0.1:51821/api/admin/interface | grep -q \\\"$ORIGINAL_PORT\\\" && stun_status | grep -q '127.0.0.1:$ORIGINAL_PORT'\""

# ---------------- T14 客户端配置派生字段 ----------------
log 'T14 客户端配置 probe/selfApi 注入'
GW_IP="$(curl -s http://127.0.0.1:51821/api/admin/interface | python3 -c 'import sys,json;print(json.load(sys.stdin)["addresses"][0].split("/")[0])')"
curl -s -b /tmp/homing-fault-cookie "http://127.0.0.1:51822/api/clients/config?id=$CLIENT_ID" > /tmp/homing-client-config.json 2>/dev/null || true
client_config_ok() { python3 -c 'import json,sys
d=json.load(open("/tmp/homing-client-config.json"))
p=d.get("probe") or {}
a=d.get("selfApi") or ""
sys.exit(0 if p.get("host")==sys.argv[1] and p.get("port")==51824 and a.startswith("http://"+sys.argv[1]+":") else 1)' "$GW_IP"; }
ckq '客户端配置注入 probe.host/port 与 selfApi' 'wait_until 10 client_config_ok'

# ---------------- T15 最终一致性 ----------------
log 'T15 最终一致性/状态真实性'
ckq 'core readyz ok' 'wait_until 30 core_readyz'
ckq 'stun readyz ok 且有新鲜端点' 'wait_until 60 "stun_ok && stun_has_endpoint"'
ckq 'admin readyz ok' 'wait_until 30 admin_readyz_ok'
ckq 'plumb 心跳 ok（rp_filter 只提示不致命）' 'wait_until 30 plumb_ok'
ckq 'healthd 全部组件 ok（90s 内收敛）' 'wait_until 90 healthd_all_ok'
ckq 'endpoint.json 与 stun current 一致' 'wait_until 60 stun_endpointfile_match'

trap - EXIT
cleanup
log '结果汇总'
printf '%s\n' "${RESULTS[@]}"
printf '\nPASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
[ "$FAIL" = "0" ]
