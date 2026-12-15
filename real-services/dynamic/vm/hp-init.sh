#!/bin/sh
# Minimal init for the port-22 SSH microVM.
# Root is mounted read-only; all mutable state lives in tmpfs and is wiped
# whenever QEMU is restarted (weekly reset or crash).
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/root

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts
mount -t devpts devpts /dev/pts 2>/dev/null || true
mkdir -p /run /tmp /var/log /home
mount -t tmpfs -o size=32m,nosuid,nodev tmpfs /run
mount -t tmpfs -o size=16m,nosuid,nodev tmpfs /tmp
mount -t tmpfs -o size=16m,nosuid,nodev tmpfs /var/log
mount -t tmpfs -o size=32m,nosuid,nodev tmpfs /home
mkdir -p /var/log/hp-auth
echo "hp-init: mounts ready"

# PAM captures are streamed over virtio-serial to the host-side QEMU chardev,
# which appends them to /var/lib/hp-dynamic-auth/auth.jsonl.  The collector in
# hp-core tails that file exactly as it did for the Docker SSH backend.
# The port number depends on virtio-mmio/pci enumeration (vport0p1, vport1p1,
# vport2p1, ...), so always pick the first console port.
VPORT=$(ls /dev/vport*p1 2>/dev/null | head -n 1)
if [ -n "$VPORT" ] && [ -c "$VPORT" ]; then
  ln -sf "$VPORT" /var/log/hp-auth/auth.jsonl
else
  : > /var/log/hp-auth/auth.jsonl
fi
chmod 700 /var/log/hp-auth 2>/dev/null || true
echo "hp-init: auth vport=$VPORT"

# Synthetic home directories, copied into the writable tmpfs on every boot.
if [ -d /opt/hp-fake-home ]; then
  cp -a /opt/hp-fake-home/. /home/ 2>/dev/null || true
  for u in admin support svc_backup; do
    [ -d "/home/$u" ] && chown -R "$u:$u" "/home/$u" 2>/dev/null || true
  done
  find /home -type d -exec chmod 755 {} + 2>/dev/null || true
  find /home -type f -exec chmod 644 {} + 2>/dev/null || true
  find /home -name '*.sh' -exec chmod 755 {} + 2>/dev/null || true
  chmod 600 /home/admin/.bash_history /home/admin/projects/portal/.env \
    /home/admin/notes/vpn-access.txt 2>/dev/null || true
  chmod 700 /home/svc_backup/.aws 2>/dev/null || true
fi
echo "hp-init: home ready"

# QEMU user-mode network: static guest address, no DHCP or DNS dependency.
# The emulated e1000 PCI NIC is a module built for the host's kernel; load it
# before looking for the interface.
if grep -q 'hp.nic=e1000' /proc/cmdline 2>/dev/null; then
  if [ -f /lib/modules/6.8.0-63-generic/kernel/drivers/net/ethernet/intel/e1000/e1000.ko.zst ]; then
    insmod /lib/modules/6.8.0-63-generic/kernel/drivers/net/ethernet/intel/e1000/e1000.ko.zst 2>/dev/null || true
  fi
fi
if grep -q 'hp.net=0' /proc/cmdline 2>/dev/null; then
  echo "hp-init: net skipped by cmdline"
else
  IFACE=""
  for i in /sys/class/net/*; do
    n=$(basename "$i")
    [ "$n" = "lo" ] && continue
    IFACE="$n"
    break
  done
  if grep -q 'hp.net=ifconfig' /proc/cmdline 2>/dev/null; then
    echo "hp-init: ifconfig $IFACE"
    timeout 15 ifconfig lo up 2>/dev/null || true
    if [ -n "$IFACE" ]; then
      timeout 15 ifconfig "$IFACE" 10.0.2.15 netmask 255.255.255.0 up 2>/dev/null || true
    fi
  else
    echo "hp-init: lo up"
    timeout 10 ip link set lo up 2>/dev/null || true
    if [ -n "$IFACE" ]; then
      echo "hp-init: link up $IFACE"
      timeout 10 ip link set "$IFACE" up 2>/dev/null || true
      echo "hp-init: addr add $IFACE"
      timeout 10 ip addr add 10.0.2.15/24 dev "$IFACE" nodad 2>/dev/null || true
      if ! grep -q 'hp.noroute=1' /proc/cmdline 2>/dev/null; then
        echo "hp-init: route add $IFACE"
        timeout 10 ip route add default via 10.0.2.2 dev "$IFACE" 2>/dev/null || true
      else
        echo "hp-init: route skipped"
      fi
    fi
  fi
  echo "hp-init: net ready iface=$IFACE"
fi
hostname hp-portal 2>/dev/null || true

mkdir -p /run/sshd
chmod 700 /run/sshd 2>/dev/null || true
echo "hp-init: starting sshd"
exec /usr/sbin/sshd -D -e
