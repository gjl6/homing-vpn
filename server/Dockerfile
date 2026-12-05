# 归途（Homing）服务端一体化镜像
#
# 一个镜像包含全部组件，由 compose 用不同 command 分别启动：
#   homing  core  ...   隧道核心（内核隧道 + NAT + 客户端管理 API）
#   homing  stun  ...   打洞 / 中继
#   homing  admin       管理台
#   homing  plumb       可选出口：IPv4 策略路由 / DNS 劫持
#   homing  proxy       可选出口：远程代理模式的本机透明代理
#   homing  healthd     功能级自愈守护（探测 readyz/心跳，持续失败才重启组件）
#
# 运行时基于 docker:cli（管理台需要 docker CLI + compose），
# 同时包含 core 需要的 iptables / iproute2。
#
# 运行拓扑：
#   - 单容器模式：tini 作为 PID 1，homing-init 用 runit 监督
#     core / stun / admin / plumb / proxy / healthd 六个子进程；
#   - 分容器模式：每个服务一个容器，healthd 用 docker restart 自愈（mode=split）。
#
# 可选「远程代理」出口需要一个本机透明代理；这里把对应静态二进制一并打进
# 镜像，保证发布物仍然只有一个 homing 镜像。可用 --build-arg MIHOMO_IMAGE=... 固定版本。

ARG MIHOMO_IMAGE=metacubex/mihomo:v1.19.34
# 受限网络下可覆盖 Go 模块代理，例如 --build-arg GOPROXY=https://goproxy.cn,direct
# 注意：core/admin 已改为使用仓库内 vendor 离线构建，GOPROXY 仅为兼容旧构建参数保留。
ARG GOPROXY=https://proxy.golang.org,direct

# ---------- 构建 homing-core（vendor 离线构建） ----------
FROM --platform=$BUILDPLATFORM golang:1.22-alpine AS build-core
ARG TARGETOS=linux
ARG TARGETARCH
ARG GOPROXY
WORKDIR /src
ENV CGO_ENABLED=0 \
    GOFLAGS=-mod=vendor
# 先单独拷贝 go.mod / go.sum / vendor：业务代码改动不会让体积较大的 vendor 层缓存失效。
# 使用 vendor 后不再执行 go mod download，受限网络/离线构建机也能直接构建。
COPY homing-core/go.mod homing-core/go.sum ./
COPY homing-core/vendor ./vendor
COPY homing-core/*.go ./
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/homing-core .

# ---------- 构建 homing-stun（无外部依赖，直接构建） ----------
FROM --platform=$BUILDPLATFORM golang:1.22-alpine AS build-stun
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
ENV CGO_ENABLED=0
COPY stun-gateway/go.mod ./
COPY stun-gateway/*.go ./
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/gateway-stun .

# ---------- 构建 homing-admin（vendor 离线构建） ----------
FROM --platform=$BUILDPLATFORM golang:1.22-alpine AS build-admin
ARG TARGETOS=linux
ARG TARGETARCH
ARG GOPROXY
WORKDIR /src
ENV CGO_ENABLED=0 \
    GOFLAGS=-mod=vendor
COPY gateway-admin/go.mod gateway-admin/go.sum ./
COPY gateway-admin/vendor ./vendor
COPY gateway-admin/main.go gateway-admin/ui.html ./
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/gateway-admin .

# ---------- 构建 homing-healthd（自愈守护，仅标准库） ----------
FROM --platform=$BUILDPLATFORM golang:1.22-alpine AS build-healthd
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
ENV CGO_ENABLED=0
COPY homing-healthd/go.mod ./
COPY homing-healthd/*.go ./
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" -o /out/homing-healthd .

# ---------- 取代理内核静态二进制（仅用于 remote 模式的本机透明代理） ----------
FROM ${MIHOMO_IMAGE} AS mihomo

# ---------- 运行阶段 ----------
FROM docker:cli
ARG VERSION=dev
LABEL org.opencontainers.image.title="Homing" \
      org.opencontainers.image.description="Self-hosted dual-stack VPN gateway (core, hole punching, admin console, self-healing)" \
      org.opencontainers.image.source="https://github.com/gjl6/homing-vpn" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="GPL-2.0-only"

RUN apk add --no-cache \
      iptables iproute2 \
      ca-certificates tzdata \
      runit tini

COPY --from=build-core    /out/homing-core    /usr/local/bin/homing-core
COPY --from=build-stun    /out/gateway-stun   /usr/local/bin/gateway-stun
COPY --from=build-admin   /out/gateway-admin  /usr/local/bin/gateway-admin
COPY --from=build-healthd /out/homing-healthd /usr/local/bin/homing-healthd
COPY --from=mihomo        /mihomo             /usr/local/bin/mihomo

COPY docker/entrypoint.sh    /usr/local/bin/homing
COPY docker/plumber.sh       /usr/local/bin/homing-plumber
COPY docker/all-init.sh      /usr/local/bin/homing-init
COPY docker/homing-health    /usr/local/bin/homing-health
COPY docker/proxy-runner.sh  /usr/local/bin/homing-proxy-runner
COPY docker/stun-runner.sh   /usr/local/bin/homing-stun-runner
COPY docker/plumb-runner.sh  /usr/local/bin/homing-plumb-runner
COPY docker/core-port.sh     /usr/local/bin/homing-core-port
COPY docker/services         /etc/homing/services

# 注意：/etc/homing/services/*/run 的通配 chmod 覆盖 healthd 的 runit 启动脚本。
RUN chmod +x \
      /usr/local/bin/homing \
      /usr/local/bin/homing-plumber \
      /usr/local/bin/mihomo \
      /usr/local/bin/homing-init \
      /usr/local/bin/homing-health \
      /usr/local/bin/homing-healthd \
      /usr/local/bin/homing-proxy-runner \
      /usr/local/bin/homing-stun-runner \
      /usr/local/bin/homing-plumb-runner \
      /usr/local/bin/homing-core-port \
      /etc/homing/services/*/run

# 图形界面（NAS / Portainer 等）会读取下面两段声明：
# - EXPOSE 让“端口设置”里直接显示管理台 / 自检页 / 隧道端口（host 网络下无需再做映射）；
# - VOLUME 让“存储空间”里直接出现 /data，用户只要选择宿主机上的目录即可。
EXPOSE 51820/udp 51822/tcp 18081/tcp
VOLUME ["/data"]

# tini 作为所有模式的 PID 1：负责收尸和信号转发。
# all 模式下 homing-init 再用 runit 监督子进程；分容器模式行为不变。
# 默认 CMD 为 all：NAS / Portainer 图形界面不给“命令”时也能直接进单容器模式，
# 否则入口收到空参数会静默退出，表现为“一直重启、没有日志”。
ENTRYPOINT ["/sbin/tini", "-g", "--", "/usr/local/bin/homing"]
CMD ["all"]
