#!/bin/sh
# Grant persistent capabilities only to the root-owned installed network core.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if [ "$#" -ne 0 ] || [ "$(id -u)" -ne 0 ]; then
  echo "Run: sudo /opt/azadnet/enable-tun.sh" >&2
  exit 1
fi
core=/opt/azadnet/resources/core/mihomo
for entry in /opt /opt/azadnet /opt/azadnet/resources /opt/azadnet/resources/core "$core"; do
  if [ -L "$entry" ] || [ "$(stat -c %u "$entry")" != 0 ] || [ -n "$(find "$entry" -maxdepth 0 -perm /022 -print)" ]; then
    echo "Install the root-owned AzadNet .deb package first." >&2
    exit 1
  fi
done
[ -f "$core" ] || exit 1
if [ ! -c /dev/net/tun ]; then
  modprobe tun
fi
if [ ! -c /dev/net/tun ]; then
  echo "/dev/net/tun is unavailable; TUN must be enabled on the host." >&2
  exit 1
fi
setcap cap_net_admin,cap_net_raw+ep "$core"
getcap "$core"
echo "TUN permissions enabled. Run AzadNet normally, without sudo."
