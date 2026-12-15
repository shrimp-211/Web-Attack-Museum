# Port-22 SSH microVM (experimental)

This directory contains a QEMU microVM image for the real SSH backend.  It is
deliberately separate from the Docker SSH backend in `../ssh/`.

## Host limitation

The current ECS instance is itself a KVM guest and does not expose nested
virtualization:

```
$ ls -l /dev/kvm
ls: cannot access '/dev/kvm': No such file or directory
$ modprobe kvm_intel
modprobe: ERROR: could not insert 'kvm_intel': Operation not supported
$ dmesg | grep kvm
kvm_intel: VMX not supported by CPU 0
```

Therefore KVM, Firecracker and QEMU `-accel kvm` cannot run on this host.
`/proc/cpuinfo` has no `vmx`/`svm` flag.  Enabling nested virtualization must be
done at the Alibaba Cloud instance level (bare-metal or a nested-capable
instance family); it cannot be enabled from inside the guest.

## What was built

* `hp-vm-ssh:1.0` — Debian bookworm-slim + `qemu-system-x86`.
* `hp-vm-ssh-root:1.0` — the existing Docker SSH rootfs (`hp-dyn-ssh:1.0`)
  plus `iproute2`, `kmod`, `net-tools`, the host's `e1000.ko.zst`, and
  `/sbin/hp-init`.
* `build.sh` exports the rootfs to an ext4 image and copies the host kernel.
* `hp-init.sh` mounts tmpfs, copies the synthetic home data, streams PAM
  captures over virtio-serial to the host chardev, and starts sshd.

The guest boots with the host kernel 6.8.0-63-generic, a read-only ext4 root,
one virtio-blk disk, and virtio-serial.  A 128 MB guest reached
`Run /sbin/hp-init` in about 5 seconds under TCG.

## Observed limitations

* With no guest NIC address configured, sshd listens normally:
  `Server listening on 0.0.0.0 port 22`.
* Assigning an IPv4 address to the QEMU virtio-net NIC (both the `ip` and
  `ifconfig` paths) was followed by sshd never reaching `Server listening`;
  QEMU user-mode networking (slirp) under TCG on this 2-vCPU host is not
  reliable enough for production.
* A VM container limited to 256 MB was OOM-killed by its own cgroup
  (QEMU RSS ~259 MB); 320 MB was used for the next attempt.
* Under test load the host management sshd (port 65530) intermittently timed
  out during banner exchange.  Production containers remained up, but this is
  not acceptable for the public port-22 path.

For those reasons the production port 22 remains on the hardened Docker SSH
backend (`hp-dyn-ssh`) with the strict sandbox, weekly reset and resource
limits documented in README.md.  The microVM code is kept here so it can be
completed on a KVM-capable host.

## Running on a KVM-capable host

```
# on a host with /dev/kvm
./build.sh
qemu-system-x86_64 -M pc -accel kvm -cpu host -smp 1 -m 192 \
  -kernel /var/lib/hp-vm/vmlinuz \
  -append 'root=/dev/vda ro console=ttyS0 init=/sbin/hp-init clocksource=kvm-clock' \
  -drive file=/var/lib/hp-vm/ssh-rootfs.ext4,format=raw,if=virtio,readonly=on \
  -netdev user,id=n0,hostfwd=tcp:0.0.0.0:2222-:22 \
  -device virtio-net-pci,netdev=n0 \
  -device virtio-serial-pci \
  -chardev file,id=hp_auth,path=/var/lib/hp-dynamic-auth/auth.jsonl,append=on \
  -device virtserialport,chardev=hp_auth,name=hp_auth \
  -nographic -monitor none -no-reboot
```

With KVM the guest network should not suffer the TCG/slirp stalls; the
`hp-init.sh` `ip` path can be used and the definition wired into
`dyn_backends.json` with `launch: microvm`, `container_port: 2222` and
`readiness: ssh`.

## Alternative without KVM

gVisor (`runsc`) provides a user-space kernel sandbox without `/dev/kvm`.  It
is not a microVM, but it is a substantially stronger boundary than plain
`runc` and can run the existing OpenSSH image.  It can be evaluated as a
fallback if the host cannot be moved to a nested-virtualization-capable
instance.
