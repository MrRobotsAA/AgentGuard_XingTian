#!/usr/bin/env bash
# User-owned Python runtime, optionally install the native CLI. No privilege grants.
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
if (( EUID == 0 )); then echo '请用普通用户运行。仅安装系统依赖时会使用 sudo。' >&2; exit 1; fi
if [[ $(uname -s) != Linux || $# -gt 1 || (${1:-} != '' && $1 != --user-only) ]]; then
  echo '运行方式 bash setup-ubuntu.sh [--user-only]' >&2
  exit 2
fi
if [[ ${1:-} != --user-only ]]; then
  deps=(python3 python3-venv ca-certificates openssl curl iproute2 libcap2-bin wireshark-common)
  missing=()
  for dep in "${deps[@]}"; do
    if ! dpkg-query -W -f='${Status}' "$dep" 2>/dev/null | grep -q 'install ok installed'; then
      missing+=("$dep")
    fi
  done
  if (( ${#missing[@]} )); then
    sudo apt-get update
    sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}"
  fi
fi
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,11) else "需要 Python 3.11+，建议 Ubuntu 24.04 LTS")'
venv="${AGENTGUARD_VENV:-$HOME/.local/share/agentguard-xingtian/venv}"
if [[ ! -x $venv/bin/python ]]; then python3 -m venv "$venv"; fi
py="$venv/bin/python"
if [[ -d resources/wheels && $(uname -m) == x86_64 && $("$py" -c 'import sys;print(sys.implementation.cache_tag)') == cpython-312 ]]; then
  (cd resources && sha256sum --check wheels.sha256)
  "$py" -m pip install --no-index --find-links resources/wheels -r requirements-ubuntu.txt
else
  "$py" -m pip install --only-binary=:all: -r requirements-ubuntu.txt
fi
"$py" -I -c 'import psutil,yara; print("psutil", psutil.__version__, "YARA", yara.__version__)'
if [[ ${1:-} != --user-only ]]; then
  arch=$(uname -m)
  case "$arch" in
    x86_64)
      archive_sha=91eea87fa5cb74724cff6224de68ef6b28614ef825c9368a2a206cc5eb9f1299
      binary_sha=93bee441626a594656f006f1528625950d8572ec7ac318960b931960e07fefe8 ;;
    aarch64)
      archive_sha=c31b8ddb086a927ba4ad41f65e9f1bb31d0a286094fb8fc567157ec9d26dbd73
      binary_sha=629b5c3d60e4bc3fd4312795b246bdcae3ae3404f03df0f7434c06585f5f9486 ;;
    *) echo '此架构暂未提供 RustNet 安装包，可使用系统 TCP 监控。'; exit 0 ;;
  esac
  dest=/usr/local/lib/agentguard/rustnet
  if [[ -e $dest ]]; then
    echo "$binary_sha  $dest" | sha256sum --check - || { echo "已存在的 RustNet 版本不匹配，未覆盖。" >&2; exit 1; }
  else
    tmp=$(mktemp -d)
    trap 'rm -f -- "$tmp/rustnet" "$tmp/archive.tar.gz"; rmdir -- "$tmp"' EXIT
    name=rustnet-v1.8.0-$arch-unknown-linux-musl
    archive="resources/$name.tar.gz"
    if [[ ! -f $archive ]]; then
      archive="$tmp/archive.tar.gz"
      curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 "https://github.com/domcyrus/rustnet/releases/download/v1.8.0/$name.tar.gz" -o "$archive"
    fi
    echo "$archive_sha  $archive" | sha256sum --check -
    tar -xzOf "$archive" "$name/rustnet" > "$tmp/rustnet"
    echo "$binary_sha  $tmp/rustnet" | sha256sum --check -
    sudo install -D -o root -g root -m 0755 "$tmp/rustnet" "$dest"
    if [[ ! -e /usr/local/bin/rustnet && ! -L /usr/local/bin/rustnet ]]; then
      sudo ln -s "$dest" /usr/local/bin/rustnet
    fi
  fi
  "$dest" --version
fi
"$py" -B -c 'from guard.scan import ScanService; from guard.network import tcp_only; print("VALHALLA 已配置" if ScanService().status()["baseline"] else "仅启用 npm 专项规则与入口检查"); print("普通用户 TCP 模式" if tcp_only() else "RustNet 模式")'
echo '启动命令  bash start.sh'
