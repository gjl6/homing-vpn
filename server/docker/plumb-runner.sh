#!/bin/sh
# 单容器模式的出口 plumber runner（1.3.0 自愈版）：
#   - homing-plumber 只在启动时 source /data/egress.env；
#   - 启动前最多等 core healthz 30s（每 5s 一条日志），超时也照样启动
#     plumber（TUN 出来之前 plumber 自己会 fail-closed 等待，不再阻塞）；
#   - 管理台改出口配置后，按 egress.env 的内容哈希发现变化并重启 plumber，
#     等价于分容器模式下「重建 homing-egress 容器」；
#   - 子进程退出按 5/15/60s 退避重启；稳定运行 60s 后退避清零；
#   - 每轮写 /data/health/plumb-runner.json（childAlive/restarts/updatedAt）；
#   - sleep 可被 TERM 打断，退出时最多等 5s 再强杀子进程。
# POSIX sh / busybox ash 语法，不使用 bash 数组等扩展。
set -u

DATA="${DATA_DIR:-/data}"
CFG="$DATA/egress.env"
HEALTH_DIR="${HOMING_HEALTH_DIR:-/data/health}"
HEALTH_FILE="$HEALTH_DIR/plumb-runner.json"
CHILD_BIN="${PLUMB_BIN:-/usr/local/bin/homing-plumber}"
CORE_API_PORT="${CORE_API_PORT:-51821}"
CORE_WAIT_MAX="${PLUMB_CORE_WAIT:-30}"
INTERVAL=2

STOP=0
child=""
child_since=0
restarts=0
backoff_idx=0
wait_until=0
last_gen=""
gen=""
last_error=""

log() { printf '[homing-plumb] %s\n' "$*"; }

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

# 失败退避序列：5/15/60 秒
backoff_saved=0
next_backoff() {
  case "$backoff_idx" in
    0) backoff_saved=5 ;;
    1) backoff_saved=15 ;;
    *) backoff_saved=60 ;;
  esac
  if [ "$backoff_idx" -lt 2 ]; then
    backoff_idx=$((backoff_idx + 1))
  fi
}

# ---------- 心跳 ----------
write_health() {
  local now running pid
  now="$(now_rfc3339)"
  running=0
  if [ -n "$child" ] && kill -0 "$child" 2>/dev/null; then
    running=1
  fi
  pid=0
  [ -n "$child" ] && pid="$child"
  [ -d "$HEALTH_DIR" ] || mkdir -p "$HEALTH_DIR" 2>/dev/null || true
  printf '{"component":"plumb-runner","ok":%s,"childAlive":%s,"pid":%s,"restarts":%d,"gen":"%s","updatedAt":"%s","lastError":"%s"}\n' \
    "$(bool_str "$running")" "$(bool_str "$running")" "$pid" "${restarts:-0}" \
    "$gen" "$now" "$(json_escape "$last_error")" \
    > "$HEALTH_FILE.tmp" 2>/dev/null \
    && mv -f "$HEALTH_FILE.tmp" "$HEALTH_FILE" 2>/dev/null || true
}

# ---------- 子进程管理 ----------
stop_child() {
  local cpid="$child" n=0
  child=""
  child_since=0
  [ -n "$cpid" ] || return 0
  kill -0 "$cpid" 2>/dev/null || { wait "$cpid" 2>/dev/null || true; return 0; }
  kill -TERM "$cpid" 2>/dev/null || true
  # plumber 收到 TERM 后要清理 ip rule/iptables，它自己的看门狗最多等 5s，
  # 这里留到 8s 再强杀，避免把它的清理过程打断。
  while [ "$n" -lt 8 ] && kill -0 "$cpid" 2>/dev/null; do
    sleep 1
    n=$((n + 1))
  done
  if kill -0 "$cpid" 2>/dev/null; then
    log "plumber 未在 8s 内退出，强制结束"
    kill -KILL "$cpid" 2>/dev/null || true
  fi
  wait "$cpid" 2>/dev/null || true
  return 0
}

start_child() {
  child_since="$(now_epoch)"
  log "启动 plumber（配置=$CFG）"
  "$CHILD_BIN" &
  child=$!
  last_error=""
}

# ---------- 启动前最多等 core 30s（不阻塞启动流程） ----------
wait_for_core() {
  local waited=0
  while [ "$waited" -lt "$CORE_WAIT_MAX" ] && [ "$STOP" = "0" ]; do
    if wget -q -T 2 -O /dev/null "http://127.0.0.1:$CORE_API_PORT/healthz" 2>/dev/null; then
      [ "$waited" -gt 0 ] && log "core 已就绪（等待 ${waited}s）"
      return 0
    fi
    if [ $((waited % 5)) -eq 0 ]; then
      log "等待 core 就绪（已等 ${waited}s，最多 ${CORE_WAIT_MAX}s）"
    fi
    sleep 1
    waited=$((waited + 1))
  done
  log "core 在 ${CORE_WAIT_MAX}s 内未就绪，仍先启动 plumber（TUN 就绪后自动收敛）"
  return 0
}

# ---------- 退出 ----------
cleanup_and_exit() {
  trap '' INT TERM HUP
  log "收到退出信号，停止 plumber"
  stop_child
  last_error=""
  write_health
  exit 0
}

# ---------- 主流程 ----------
trap 'STOP=1' INT TERM

[ -d "$HEALTH_DIR" ] || mkdir -p "$HEALTH_DIR" 2>/dev/null || true
gen="$(hash_file "$CFG")"
last_gen="$gen"
log "启动 plumb runner: data=$DATA 配置=$CFG"
wait_for_core

while [ "$STOP" = "0" ]; do
  gen="$(hash_file "$CFG")"

  # 1) 配置内容变化 → 重启 plumber（让它重新 source egress.env）
  if [ "$gen" != "$last_gen" ]; then
    log "出口配置内容变化，重启 plumber"
    stop_child
    backoff_idx=0
    wait_until=0
    last_gen="$gen"
    write_health
    sleep_interruptible 1
    continue
  fi

  now="$(now_epoch)"

  # 2) 子进程不存在：按退避等待后启动
  if [ -z "$child" ]; then
    if [ "$now" -lt "$wait_until" ]; then
      write_health
      sleep_interruptible "$INTERVAL"
      continue
    fi
    start_child
    write_health
    sleep_interruptible "$INTERVAL"
    continue
  fi

  # 3) 子进程退出 → 退避后重启
  if ! kill -0 "$child" 2>/dev/null; then
    wait "$child" 2>/dev/null || true
    child=""
    child_since=0
    restarts=$((restarts + 1))
    next_backoff
    wait_until=$((now + backoff_saved))
    last_error="plumber 进程退出"
    log "plumber 进程退出（累计重启 ${restarts} 次），${backoff_saved}s 后重启"
    write_health
    sleep_interruptible "$INTERVAL"
    continue
  fi

  # 4) 稳定运行 60s 后清零退避
  if [ "$child_since" != "0" ] && [ $((now - child_since)) -ge 60 ]; then
    backoff_idx=0
  fi

  write_health
  sleep_interruptible "$INTERVAL"
done

cleanup_and_exit
