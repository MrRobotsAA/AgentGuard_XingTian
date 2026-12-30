#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
if (( EUID == 0 )); then
  echo "请使用普通用户启动 AgentGuard。" >&2
  exit 1
fi
py="${AGENTGUARD_VENV:-$HOME/.local/share/agentguard-xingtian/venv}/bin/python"
if [[ ! -x $py ]] || ! "$py" -I -c 'import yara, psutil' 2>/dev/null; then
  echo "请先运行 bash setup-ubuntu.sh，或用 python3 server.py 仅启动基础服务。" >&2
  exit 1
fi
exec "$py" -B server.py "$@"
