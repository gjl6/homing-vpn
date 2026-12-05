#!/bin/sh
# 单容器模式的 remote 出口 runner（1.3.0 功能级自愈版）：
#   - 管理台写 /data/egress.json 和 /data/proxy/config.yaml；
#   - enabled=true 且 mode=remote 时启动 mihomo，否则停掉；
#   - 每 2 秒做一次「功能探测」：进程存活 + TUN 存在/UP/有 IPv4 +
#     external-controller 127.0.0.1:19090/version 可访问（Bearer 鉴权）；
#   - 连续 3 次探测失败或进程退出 → 重启 mihomo，退避 5/15/60/180/600 秒；
#   - mihomo 的 stderr 追加到 /data/proxy/mihomo.log（>512KB 截断保留尾部），
#     status 里带最后一条 error/fatal 作为 logTail；
#   - 配置变化用内容哈希（sha256sum，缺失时回退 md5sum/mtime）检测；
#   - 每 2s 写 /data/proxy/status.json（兼容旧字段）和 /data/health/proxy.json
#     （健康判定契约），代理未启用时也写 ok=true 的空闲心跳。
# POSIX sh / busybox ash 语法，不使用 bash 数组等扩展。
set -u

DATA="${DATA_DIR:-/data}"
PROXY_DIR="$DATA/proxy"
CONF="$PROXY_DIR/config.yaml"
EGRESS_CFG="$DATA/egress.json"
STATUS_FILE="$PROXY_DIR/status.json"
HEALTH_DIR="${HOMING_HEALTH_DIR:-/data/health}"
HEALTH_FILE="$HEALTH_DIR/proxy.json"
LOG_FILE="$PROXY_DIR/mihomo.log"
SECRET_FILE="$PROXY_DIR/api-secret"
MIHOMO_BIN="${MIHOMO_BIN:-/usr/local/bin/mihomo}"
API_ADDR="${MIHOMO_API:-127.0.0.1:19090}"
LOG_MAX_BYTES="${MIHOMO_LOG_MAX:-524288}"
TUN_DEFAULT="homing-proxy"
INTERVAL=2

# ---------- 运行时状态 ----------
STOP=0
child=""
restarts=0
backoff_idx=0
wait_until=0
fail_count=0
healthy_since=0
last_gen=""
last_error=""
cur_enabled=0
cur_mode="tun"
cur_tun="$TUN_DEFAULT"
proc_ok=0
tun_ready=0
api_ok=0
api_supported=0
tun_missing=0
log_tail=""
msg="等待配置"

log() { printf '[homing-proxy] %s\n' "$*"; }

# ---------- 小工具 ----------
now_rfc3339() { date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date 2>/dev/null || printf 'unknown'; }
now_epoch() {
  local t
  t="$(date +%s 2>/dev/null || printf '0')"
  case "$t" in
    ''|*[!0-9]*) t=0 ;;
  esac
  printf '%s' "$t"
}
bool_str() { if [ "$1" = "1" ]; then printf 'true'; else printf 'false'; fi; }
json_escape() { printf '%s' "$1" | tr -d '\r' | tr '\n' ' ' | sed 's/[\\"]//g'; }

# 文件内容哈希：优先 sha256sum；没有则 md5sum；都没有就退化为 mtime+size。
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

# ---------- 配置解析（egress.json，管理台原子写） ----------
cfg_enabled() {
  [ -f "$EGRESS_CFG" ] || return 1
  grep -Eq '"enabled"[[:space:]]*:[[:space:]]*true' "$EGRESS_CFG" 2>/dev/null
}

cfg_remote() {
  [ -f "$EGRESS_CFG" ] || return 1
  grep -Eq '"mode"[[:space:]]*:[[:space:]]*"remote"' "$EGRESS_CFG" 2>/dev/null
}

cfg_mode() {
  [ -f "$EGRESS_CFG" ] || { printf 'tun'; return 0; }
  local m
  m="$(sed -n 's/.*"mode"[[:space:]]*:[[:space:]]*"\([a-zA-Z]*\)".*/\1/p' "$EGRESS_CFG" 2>/dev/null | head -n 1)"
  [ -n "$m" ] || m="tun"
  printf '%s' "$m"
}

cfg_tun() {
  [ -f "$EGRESS_CFG" ] || { printf '%s' "$TUN_DEFAULT"; return 0; }
  local t
  t="$(sed -n 's/.*"tun"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$EGRESS_CFG" 2>/dev/null | head -n 1)"
  [ -n "$t" ] || t="$TUN_DEFAULT"
  printf '%s' "$t"
}

# 代理配置（config.yaml + egress.json）内容哈希，替代秒级 mtime。
gen_sig() { printf '%s:%s' "$(hash_file "$CONF")" "$(hash_file "$EGRESS_CFG")"; }

# ---------- 功能探测 ----------
tun_link_up() { ip link show dev "$1" 2>/dev/null | grep -q '<[^>]*UP'; }
tun_has_ipv4() { ip -4 addr show dev "$1" 2>/dev/null | grep -q 'inet '; }
tun_ok() { tun_link_up "$1" && tun_has_ipv4 "$1"; }

read_secret() {
  [ -s "$SECRET_FILE" ] || { printf ''; return 0; }
  tr -d ' \t\r\n' < "$SECRET_FILE" 2>/dev/null || printf ''
}

# external-controller /version：mihomo 带 secret 时必须带 Bearer。
# 老版本管理台生成的 config.yaml 没有 external-controller，此时跳过探测而不是
# 让 runner 误判为故障把 mihomo 反复重启。
api_probe() {
  local secret
  [ -f "$CONF" ] || return 1
  grep -q 'external-controller' "$CONF" 2>/dev/null || return 2
  secret="$(read_secret)"
  if [ -n "$secret" ]; then
    wget -q -T 2 -O /dev/null --header "Authorization: Bearer $secret" "http://$API_ADDR/version" 2>/dev/null
  else
    wget -q -T 2 -O /dev/null "http://$API_ADDR/version" 2>/dev/null
  fi
}

# ---------- mihomo 日志文件 ----------
trim_log() {
  local size
  [ -f "$LOG_FILE" ] || return 0
  size="$(stat -c %s "$LOG_FILE" 2>/dev/null || printf '0')"
  case "$size" in
    ''|*[!0-9]*) return 0 ;;
  esac
  if [ "$size" -gt "$LOG_MAX_BYTES" ]; then
    # 保留尾部（约一半上限），避免文件无限增长。
    tail -c $((LOG_MAX_BYTES / 2)) "$LOG_FILE" > "$LOG_FILE.tmp" 2>/dev/null \
      && mv -f "$LOG_FILE.tmp" "$LOG_FILE" 2>/dev/null \
      || rm -f "$LOG_FILE.tmp" 2>/dev/null
  fi
}

read_log_tail() {
  [ -f "$LOG_FILE" ] || { printf ''; return 0; }
  grep -iE 'error|fatal' "$LOG_FILE" 2>/dev/null | tail -n 1 | tr -d '\r' | cut -c1-240
}

# ---------- 子进程管理 ----------
stop_child() {
  local cpid="$child" n=0
  child=""
  [ -n "$cpid" ] || return 0
  kill -0 "$cpid" 2>/dev/null || { wait "$cpid" 2>/dev/null || true; return 0; }
  kill -TERM "$cpid" 2>/dev/null || true
  while [ "$n" -lt 5 ] && kill -0 "$cpid" 2>/dev/null; do
    sleep 1
    n=$((n + 1))
  done
  if kill -0 "$cpid" 2>/dev/null; then
    kill -KILL "$cpid" 2>/dev/null || true
  fi
  wait "$cpid" 2>/dev/null || true
  return 0
}

start_child() {
  mkdir -p "$PROXY_DIR" 2>/dev/null || true
  : >> "$LOG_FILE" 2>/dev/null || true
  log "启动 mihomo（config=$CONF 日志=$LOG_FILE）"
  # stderr 追加到日志文件（mihomo 的运行日志/错误都在 stderr），stdout 留给容器日志。
  "$MIHOMO_BIN" -d "$PROXY_DIR" -f "$CONF" 2>> "$LOG_FILE" &
  child=$!
  fail_count=0
  healthy_since=0
  last_error=""
}

# 失败退避序列：5/15/60/180/600 秒。结果放全局 backoff_saved，并推进下一次的退避档位。
backoff_saved=0
next_backoff() {
  case "$backoff_idx" in
    0) backoff_saved=5 ;;
    1) backoff_saved=15 ;;
    2) backoff_saved=60 ;;
    3) backoff_saved=180 ;;
    *) backoff_saved=600 ;;
  esac
  if [ "$backoff_idx" -lt 4 ]; then
    backoff_idx=$((backoff_idx + 1))
  fi
}

# ---------- 状态文件（管理台 + healthd） ----------
ensure_dirs() {
  mkdir -p "$PROXY_DIR" 2>/dev/null || true
  [ -d "$HEALTH_DIR" ] || mkdir -p "$HEALTH_DIR" 2>/dev/null || true
}

write_status_files() {
  local now running ok pid msg_e err_e tail_e
  now="$(now_rfc3339)"
  running=0
  [ -n "$child" ] && kill -0 "$child" 2>/dev/null && running=1
  # ok 表示组件功能是否正常：未启用时是健康空闲；tun 模式不需要本机 mihomo，
  # 也视为健康空闲；只有 remote 模式才要求“进程 + TUN + API”都在。
  ok=0
  if [ "$cur_enabled" != "1" ] || [ "$cur_mode" != "remote" ]; then
    ok=1
  elif [ "$running" = "1" ] && [ "$tun_ready" = "1" ] && [ "$api_ok" = "1" ] && [ "$tun_missing" = "0" ]; then
    ok=1
  fi
  pid=0
  [ -n "$child" ] && pid="$child"

  ensure_dirs
  trim_log
  log_tail="$(read_log_tail)"
  msg_e="$(json_escape "$msg")"
  err_e="$(json_escape "$last_error")"
  tail_e="$(json_escape "$log_tail")"

  # 兼容旧管理台读取：running/pid/tun/updatedAt/message 保持语义不变。
  printf '{"running":%s,"pid":%s,"tun":"%s","updatedAt":"%s","message":"%s","enabled":%s,"mode":"%s","tunReady":%s,"apiOk":%s,"gen":"%s","checks":{"process":%s,"tun":%s,"api":%s},"lastError":"%s","restartCount":%d,"logTail":"%s","heartbeatAt":"%s"}\n' \
    "$(bool_str "$running")" "$pid" "$cur_tun" "$now" "$msg_e" \
    "$(bool_str "$cur_enabled")" "$cur_mode" "$(bool_str "$tun_ready")" "$(bool_str "$api_ok")" \
    "$last_gen" \
    "$(bool_str "$proc_ok")" "$(bool_str "$tun_ready")" "$(bool_str "$api_ok")" \
    "$err_e" "${restarts:-0}" "$tail_e" "$now" \
    > "$STATUS_FILE.tmp" 2>/dev/null \
    && mv -f "$STATUS_FILE.tmp" "$STATUS_FILE" 2>/dev/null || true

  printf '{"component":"proxy","ok":%s,"running":%s,"enabled":%s,"mode":"%s","tun":"%s","tunReady":%s,"apiOk":%s,"pid":%s,"gen":"%s","updatedAt":"%s","checks":{"process":%s,"tun":%s,"api":%s},"lastError":"%s","restartCount":%d,"logTail":"%s"}\n' \
    "$(bool_str "$ok")" "$(bool_str "$running")" "$(bool_str "$cur_enabled")" \
    "$cur_mode" "$cur_tun" \
    "$(bool_str "$tun_ready")" "$(bool_str "$api_ok")" "$pid" "$last_gen" "$now" \
    "$(bool_str "$proc_ok")" "$(bool_str "$tun_ready")" "$(bool_str "$api_ok")" \
    "$err_e" "${restarts:-0}" "$tail_e" \
    > "$HEALTH_FILE.tmp" 2>/dev/null \
    && mv -f "$HEALTH_FILE.tmp" "$HEALTH_FILE" 2>/dev/null || true
}

# ---------- 单轮 reconcile ----------
reconcile_once() {
  local now enabled mode tun gen want conf_ok rem
  now="$(now_epoch)"

  # 1) 读配置（内容哈希作为 gen）
  enabled=0
  if cfg_enabled; then enabled=1; fi
  mode="$(cfg_mode)"
  [ "$mode" = "remote" ] || mode="tun"
  tun="$(cfg_tun)"
  case "$tun" in
    *[!A-Za-z0-9_.-]*|'') tun="$TUN_DEFAULT" ;;
  esac
  [ "${#tun}" -le 15 ] || tun="$TUN_DEFAULT"
  gen="$(gen_sig)"
  conf_ok=0
  [ -f "$CONF" ] && conf_ok=1

  if [ "$enabled" != "$cur_enabled" ] || [ "$mode" != "$cur_mode" ] || [ "$tun" != "$cur_tun" ]; then
    log "出口配置: enabled=$enabled mode=$mode tun=$tun"
    cur_enabled="$enabled"
    cur_mode="$mode"
    cur_tun="$tun"
  fi

  # 2) 是否需要本机代理
  want=0
  [ "$enabled" = "1" ] && [ "$mode" = "remote" ] && [ "$conf_ok" = "1" ] && want=1

  tun_missing=0
  if [ ! -e /dev/net/tun ]; then
    tun_missing=1
  fi

  if [ "$want" = "0" ]; then
    if [ -n "$child" ]; then
      stop_child
      log "关闭本机透明代理（未启用远程代理）"
    fi
    last_gen="$gen"
    fail_count=0
    healthy_since=0
    wait_until=0
    backoff_idx=0
    last_error=""
    proc_ok=0
    tun_ready=0
    api_ok=0
    if [ "$enabled" = "1" ] && [ "$conf_ok" = "0" ]; then
      msg="缺少代理配置 $CONF"
    else
      msg="未启用远程代理"
    fi
    write_status_files
    return 0
  fi

  if [ "$tun_missing" = "1" ]; then
    if [ -n "$child" ]; then
      stop_child
    fi
    # 设备出现后应立即尝试启动，不要把之前的退避带过来。
    backoff_idx=0
    wait_until=0
    fail_count=0
    healthy_since=0
    last_error="缺少 /dev/net/tun，远程代理出口不可用"
    msg="缺少 /dev/net/tun：请给容器加设备 /dev/net/tun（或 MKNOD 能力）"
    proc_ok=0
    tun_ready=0
    api_ok=0
    write_status_files
    return 0
  fi

  # 3) 配置内容变化 → 重启 mihomo
  if [ -n "$child" ] && [ "$gen" != "$last_gen" ]; then
    log "代理配置内容变化，重启 mihomo"
    stop_child
    backoff_idx=0
    wait_until=0
  fi
  last_gen="$gen"

  # 4) 子进程不存在：按退避等待后启动
  if [ -z "$child" ]; then
    proc_ok=0
    tun_ready=0
    api_ok=0
    if [ "$now" -lt "$wait_until" ]; then
      rem=$((wait_until - now))
      msg="功能探测失败，${rem}s 后重启 mihomo"
      write_status_files
      return 0
    fi
    start_child
    msg="正在启动 mihomo"
    write_status_files
    return 0
  fi

  # 5) 进程退出 → 退避后重启
  if ! kill -0 "$child" 2>/dev/null; then
    wait "$child" 2>/dev/null || true
    child=""
    fail_count=0
    restarts=$((restarts + 1))
    next_backoff
    wait_until=$((now + backoff_saved))
    last_error="mihomo 进程退出"
    log "mihomo 进程退出（累计重启 ${restarts} 次），${backoff_saved}s 后重启"
    proc_ok=0
    tun_ready=0
    api_ok=0
    msg="mihomo 进程退出，${backoff_saved}s 后重启"
    write_status_files
    return 0
  fi

  # 6) 功能探测：进程 + TUN + external-controller
  proc_ok=1
  if tun_ok "$cur_tun"; then tun_ready=1; else tun_ready=0; fi
  rem=0
  api_ok=0
  if api_probe; then
    api_ok=1
    api_supported=1
  else
    rem=$?
    if [ "$rem" = "2" ]; then
      # 配置里没有 external-controller：沿用旧配置时跳过 API 探测，只告警一次。
      api_supported=0
      api_ok=1
    else
      api_supported=1
      api_ok=0
    fi
  fi

  if [ "$tun_ready" = "1" ] && [ "$api_ok" = "1" ]; then
    if [ "$fail_count" != "0" ]; then
      log "功能探测恢复正常"
    fi
    fail_count=0
    last_error=""
    if [ "$healthy_since" = "0" ]; then
      healthy_since="$now"
    elif [ $((now - healthy_since)) -ge 60 ]; then
      # 稳定运行 60s 后清零退避，下次故障从 5s 重新开始。
      backoff_idx=0
    fi
    if [ "$tun_ready" = "1" ] && [ "$api_supported" = "0" ]; then
      msg="本机代理运行中（未配置 external-controller，跳过 API 探测）"
    else
      msg="本机代理运行中"
    fi
    write_status_files
    return 0
  fi

  # 有失败项
  healthy_since=0
  fail_count=$((fail_count + 1))
  if [ "$tun_ready" != "1" ]; then
    last_error="TUN ${cur_tun} 未就绪（不存在/未 UP/无 IPv4）"
  else
    last_error="external-controller $API_ADDR/version 探测失败"
  fi
  if [ "$fail_count" = "1" ]; then
    log "功能探测失败: $last_error"
  fi

  if [ "$fail_count" -ge 3 ]; then
    log "连续 3 次功能探测失败，重启 mihomo"
    stop_child
    restarts=$((restarts + 1))
    next_backoff
    now="$(now_epoch)"
    wait_until=$((now + backoff_saved))
    fail_count=0
    msg="连续探测失败，${backoff_saved}s 后重启 mihomo"
  else
    msg="功能探测失败（${fail_count}/3）: $last_error"
  fi
  write_status_files
  return 0
}

# ---------- 退出清理 ----------
cleanup_and_exit() {
  trap '' INT TERM HUP
  log "收到退出信号，停止 mihomo"
  stop_child
  proc_ok=0
  tun_ready=0
  api_ok=0
  last_error=""
  msg="已停止"
  write_status_files
  exit 0
}

# ---------- 主流程 ----------
trap 'STOP=1' INT TERM

ensure_dirs
last_gen="$(gen_sig)"
log "启动 proxy runner: data=$DATA api=http://$API_ADDR 日志=$LOG_FILE"
msg="等待配置"
write_status_files

while [ "$STOP" = "0" ]; do
  reconcile_once
  sleep_interruptible "$INTERVAL"
done

cleanup_and_exit
