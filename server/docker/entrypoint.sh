#!/bin/sh
# 归途一体化镜像入口：
#   homing core  [homing-core 参数]
#   homing stun  [gateway-stun 参数]
#   homing admin [gateway-admin 参数]
#   homing plumb          # 策略路由
#   homing proxy          # remote 出口的本机透明代理（mihomo）
#   homing healthd        # 功能级自愈守护（探测 readyz/心跳，持续失败才重启）
#   homing all            # 单容器模式：runit 监督以上全部子进程
# 其它情况直接 exec 传入命令，方便 docker run --entrypoint 调试。
set -e

case "$1" in
  all)
    shift
    exec /usr/local/bin/homing-init "$@"
    ;;
  core)
    shift
    # core 以容器内 root UID 运行，capability 由 compose 限定为 NET_ADMIN + DAC_OVERRIDE。
    exec /usr/local/bin/homing-core "$@"
    ;;
  stun)
    shift
    exec /usr/local/bin/gateway-stun "$@"
    ;;
  admin)
    shift
    exec /usr/local/bin/gateway-admin "$@"
    ;;
  healthd)
    # 分容器模式由 compose 直接启动；HOMING_MODE=split 时用 docker restart 自愈。
    shift
    exec /usr/local/bin/homing-healthd "$@"
    ;;
  plumb|egress)
    shift
    exec /usr/local/bin/homing-plumber "$@"
    ;;
  proxy)
    # remote 出口的本机透明代理：统一由 proxy-runner 托管（读 /data/egress.json 决定启停
    # mihomo、做功能探测与退避重启，并写 /data/health/proxy.json 心跳供 healthd/healthcheck
    # 使用）。单容器模式由 runit 的 proxy 服务启动同一个 runner，两种模式行为一致。
    shift
    # Docker 的 /dev 是 tmpfs，镜像里的设备节点会被覆盖，运行时补一次
    mkdir -p /dev/net 2>/dev/null || true
    [ -e /dev/net/tun ] || mknod /dev/net/tun c 10 200 2>/dev/null || true
    exec /usr/local/bin/homing-proxy-runner
    ;;
  *)
    # 图形界面没传任何命令时，默认进单容器 all 模式，避免静默退出导致反复重启。
    if [ "$#" -eq 0 ]; then
      exec /usr/local/bin/homing-init
    fi
    exec "$@"
    ;;
esac
