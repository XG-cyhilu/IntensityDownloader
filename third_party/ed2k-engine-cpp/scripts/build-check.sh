#!/usr/bin/env bash
# 并行 agent 共用一个构建目录时的编译自检入口。
#
# 【为什么需要它】多个 agent 同时改不同文件时, 如果各自直接 cmake --build 同一个目录, MSBuild
# 会互相覆盖中间产物并给出假的错误。给每个 agent 配一个独立构建目录又太贵(一次全量 configure +
# 首建的代价远大于一次增量编译)。所以: 一个共享目录 + 一把互斥锁, 增量编译串行排队。
#
# 【为什么不是 flock】Git Bash 的 MSYS 环境里没有 flock。mkdir 在 NTFS 上是原子的, 用它当锁。
#
# 用法:
#   scripts/build-check.sh            # 只编译静态库, 最快, 够查类型错误
#   scripts/build-check.sh tests      # 连测试目标一起编译(要跑测试时用)
#   scripts/build-check.sh tests -- --gtest_filter='UploadSession.*'
#                                     # 编译后直接跑指定测试子集
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ED2K_BUILD_DIR:-$REPO/build/default}"
LOCK="$BUILD_DIR.lock"
CONFIG="${ED2K_BUILD_CONFIG:-Debug}"
# 锁的上限: 一次增量编译远快于此; 超时说明持锁者已经异常退出, 抢锁继续而不是无限等。
LOCK_TIMEOUT="${ED2K_BUILD_LOCK_TIMEOUT:-900}"

target="ed2k_core"
if [[ "${1:-}" == "tests" ]]; then target="ed2k_tests"; shift; fi
gtest_args=()
if [[ "${1:-}" == "--" ]]; then shift; gtest_args=("$@"); fi

waited=0
until mkdir "$LOCK" 2>/dev/null; do
  if (( waited >= LOCK_TIMEOUT )); then
    echo "build-check: 等锁超过 ${LOCK_TIMEOUT}s, 判定持锁者已死, 强行接管" >&2
    rm -rf "$LOCK"; continue
  fi
  sleep 5; waited=$((waited + 5))
done
trap 'rm -rf "$LOCK"' EXIT

echo "build-check: 编译 $target ($CONFIG) ..." >&2
if ! cmake --build "$BUILD_DIR" --config "$CONFIG" --target "$target" -- -m 2>&1 \
     | grep -E "error|错误|Build FAILED|已成功生成" | head -40; then
  : # grep 无命中不算失败
fi
# grep 会吃掉退出码, 重跑一次静默构建拿真实结果(增量, 几乎零成本)。
if ! cmake --build "$BUILD_DIR" --config "$CONFIG" --target "$target" -- -m >/dev/null 2>&1; then
  echo "build-check: 编译失败" >&2
  exit 1
fi
echo "build-check: 编译通过" >&2

if (( ${#gtest_args[@]} )); then
  echo "build-check: 运行 ${gtest_args[*]}" >&2
  "$BUILD_DIR/$CONFIG/ed2k_tests.exe" "${gtest_args[@]}"
fi
