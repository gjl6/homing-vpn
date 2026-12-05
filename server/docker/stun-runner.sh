#!/bin/sh
# 单容器模式的打洞/中继 runner（1.3.0 自愈版）：
#   - 不再阻塞等 core：直接启动 gateway-stun，-target 按
#     /data/core-port（core 1.3.0 原子写）→ core API → 环境变量/51820 的优先级取值，
#     core 未就绪时先用已知端口启动，core 起来后 target 变化会自动重启对齐；
#   - /data/core-port 与 /data/settings.json（stunPort）用内容哈希检测变化，
#     变化即重启 gateway-stun（端口只在启动时生效）；
#   - 子进程退出按 5/15/60s 退避重启；稳定运行 60s 后退避清零；
#   - 每轮写 /data/health/stun-runner.json（childAlive/restarts/updatedAt）；
#   - sleep 可被 TERM 打断，退出时最多等 5s 再强杀子进程。
# POSIX sh / busybox ash 语法，不使用 bash 数组等扩展。
set -u

DATA="${DATA_DIR:-/data}"
HEALTH_DIR="${HOMING_HEALTH_DIR:-/data/health}"
HEALTH_FILE="$HEALTH_DIR/stun-runner.json"
CHILD_BIN="${STUN_BIN:-/usr/local/bin/gateway-stun}"
CORE_PORT_BIN="${CORE_PORT_BIN:-/usr/local/bin/homing-core-port}"
CORE_API_PORT="${CORE_API_PORT:-51821}"
DEFAULT_CORE_PORT="${CORE_PORT:-51820}"
DATA_CORE_PORT="$DATA/core-port"
SETTINGS="$DATA/settings.json"
STATUS_PORT="${STUN_STATUS_PORT:-51831}"
PUBLIC_HTTP="${STUN_PUBLIC_HTTP:-:18081}"
STUN_PORT_ENV="${STUN_PORT:-}"
INTERVAL=2

STOP=0
child=""
child_since=0
restarts=0
backoff_idx=0
wait_until=0
last_sig=""
cur_target=""
last_error=""

log() { printf '[homing-stun] %s\n' "$*"; }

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

port_valid() {
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "$1" -ge 1 ] 2>/dev/null && [ "$1" -le 65535 ] 2>/dev/null
}

# 解析 core 监听端口：优先用镜像里的 homing-core-port（与旧行为一致），
# 二进制不存在时用内置等价逻辑兜底：/data/core-port → core API → 默认 51820。
resolve_target() {
  local port="" body
  # 优先复用镜像里的 homing-core-port（与旧行为一致）；加 timeout 防止 core 卡死时
  # 这个外部脚本无限等待，拖住 reconcile 循环。
  if [ -x "$CORE_PORT_BIN" ]; then
    if command -v timeout >/dev/null 2>&1; then
      port="$(timeout 3 "$CORE_PORT_BIN" 2>/dev/null | head -n 1 | tr -d ' \r\n')"
    else
      port="$("$CORE_PORT_BIN" 2>/dev/null | head -n 1 | tr -d ' \r\n')"
    fi
    port_valid "$port" || port=""
  fi
  if [ -z "$port" ] && [ -s "$DATA_CORE_PORT" ]; then
    port="$(cat "$DATA_CORE_PORT" 2>/dev/null | head -n 1 | tr -d ' \r\n')"
    port_valid "$port" || port=""
  fi
  if [ -z "$port" ]; then
    body="$(wget -q -T 2 -O - "http://127.0.0.1:$CORE_API_PORT/api/admin/interface" 2>/dev/null || true)"
    port="$(printf '%s' "$body" | sed -n 's/.*"listenPort"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' | tail -n 1)"
    port_valid "$port" || port=""
  fi
  [ -n "$port" ] || port="$DEFAULT_CORE_PORT"
  printf '%s' "$port"
}

# 重启判定签名：core-port 内容哈希 + settings.json 内容哈希 + 解析出的 target。
# target 单独纳入是因为 core 尚未写 /data/core-port 时端口可能来自 core API。
current_sig() {
  printf '%s|%s|%s' \
    "$(hash_file "$DATA_CORE_PORT")" \
    "$(hash_file "$SETTINGS")" \
    "$(resolve_target)"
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
  printf '{"component":"stun-runner","ok":%s,"childAlive":%s,"pid":%s,"target":"127.0.0.1:%s","restarts":%d,"updatedAt":"%s","lastError":"%s"}\n' \
    "$(bool_str "$running")" "$(bool_str "$running")" "$pid" "$cur_target" \
    "${restarts:-0}" "$now" "$(json_escape "$last_error")" \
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
  while [ "$n" -lt 5 ] && kill -0 "$cpid" 2>/dev/null; do
    sleep 1
    n=$((n + 1))
  done
  if kill -0 "$cpid" 2>/dev/null; then
    log "gateway-stun 未在 5s 内退出，强制结束"
    kill -KILL "$cpid" 2>/dev/null || true
  fi
  wait "$cpid" 2>/dev/null || true
  return 0
}

start_child() {
  local target
  target="$(resolve_target)"
  cur_target="$target"
  child_since="$(now_epoch)"
  log "启动 gateway-stun（target 127.0.0.1:$target）"
  set -- -target "127.0.0.1:$target" \
    -state-file "$DATA/stun/endpoint.json" \
    -config-file "$DATA/stun/config.json" \
    -settings-file "$SETTINGS" \
    -http "127.0.0.1:$STATUS_PORT" \
    -public-http "$PUBLIC_HTTP" \
    -upnp
  if [ -n "$STUN_PORT_ENV" ]; then
    set -- "$@" -listen "$STUN_PORT_ENV"
  fi
  "$CHILD_BIN" "$@" &
  child=$!
  last_error=""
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

# ---------- 退出 ----------
cleanup_and_exit() {
  trap '' INT TERM HUP
  log "收到退出信号，停止 gateway-stun"
  stop_child
  last_error=""
  write_health
  exit 0
}

# ---------- 主流程 ----------
trap 'STOP=1' INT TERM

[ -d "$HEALTH_DIR" ] || mkdir -p "$HEALTH_DIR" 2>/dev/null || true
mkdir -p "$DATA/stun" 2>/dev/null || true
log "启动 stun runner: data=$DATA status=http://127.0.0.1:$STATUS_PORT"
last_sig="$(current_sig)"

while [ "$STOP" = "0" ]; do
  gen_sig="$(current_sig)"

  # 1) core-port / settings.json / target 变化 → 重启（端口只在启动时生效）
  if [ "$gen_sig" != "$last_sig" ]; then
    log "core-port/settings/target 变化，重启 gateway-stun"
    stop_child
    backoff_idx=0
    wait_until=0
    last_sig="$gen_sig"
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
    last_error="gateway-stun 进程退出"
    log "gateway-stun 进程退出（累计重启 ${restarts} 次），${backoff_saved}s 后重启"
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
