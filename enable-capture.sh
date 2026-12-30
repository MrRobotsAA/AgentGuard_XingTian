#!/usr/bin/env bash
# Optional, only after an administrator authorizes persistent packet capture.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [[ $EUID != 0 || $# != 1 || $1 == root || $1 == -* ]]; then
  echo 'Usage: sudo bash enable-capture.sh "$USER"' >&2
  exit 2
fi
id "$1" >/dev/null
case "$(uname -m)" in
  x86_64) digest=93bee441626a594656f006f1528625950d8572ec7ac318960b931960e07fefe8 ;;
  aarch64) digest=629b5c3d60e4bc3fd4312795b246bdcae3ae3404f03df0f7434c06585f5f9486 ;;
  *) exit 2 ;;
esac
dest=/usr/local/lib/agentguard
group=agentguard-pcap
test -x /usr/bin/dumpcap
test ! -L "$dest"
test ! -L "$dest/rustnet"
test "$(stat -c %u "$dest/rustnet")" = 0
echo "$digest  $dest/rustnet" | sha256sum --check -
getent group "$group" >/dev/null || groupadd --system "$group"
# Leave /usr/bin/dumpcap and its distribution permissions untouched.
install -d -o root -g "$group" -m 0750 "$dest"
install -o root -g "$group" -m 0750 /usr/bin/dumpcap "$dest/dumpcap"
chown root:"$group" "$dest/rustnet"
chmod 0750 "$dest/rustnet"
for bin in rustnet dumpcap; do
  setcap cap_net_raw=ep "$dest/$bin"
done
usermod -aG "$group" "$1"
getcap "$dest/rustnet" "$dest/dumpcap"
echo "请重新登录 Ubuntu 以应用 $group 组权限。"
