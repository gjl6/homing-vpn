#!/bin/sh
# 构建归途一体化镜像（所有组件共用一个镜像，含 healthd）
set -eu
cd "$(dirname "$0")"
VERSION="${HOMING_VERSION:-1.3.1}"
exec docker build \
  --build-arg "VERSION=${VERSION}" \
  -t "homing:${VERSION}" \
  .
