#!/bin/bash
# Builds the test VM's disk once: Ubuntu 26.04, a labwc session of user alice (groups video, sudo, plugdev), no real key or token.
# Output: $CACHE/provisioned.qcow2, used read-only by run.sh. Takes a few minutes.
set -euo pipefail
CACHE=${BETTER_SUDO_VM:-$HOME/.cache/better-sudo-vm}
cd "$CACHE"
[ -f key ] || ssh-keygen -q -t ed25519 -N '' -f key
rm -f build.qcow2
qemu-img create -q -f qcow2 -b base.img -F qcow2 build.qcow2 12G
cat > user-data <<EOF
#cloud-config
users:
  - name: root
    ssh_authorized_keys: ["$(cat key.pub)"]
  - name: alice
    uid: 1001
    groups: [video, sudo, plugdev]
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat key.pub)"]
disable_root: false
package_update: true
packages: [labwc, foot, grim, libpam-u2f, python3-httpx, python3-h2, fido2-tools, tpm2-tools, pkexec]
write_files:
  - path: /etc/systemd/system/session.service
    content: |
      [Unit]
      Description=labwc session of alice on tty7
      After=systemd-user-sessions.service
      [Service]
      User=alice
      PAMName=login
      TTYPath=/dev/tty7
      StandardInput=tty
      StandardOutput=journal
      UtmpIdentifier=tty7
      UtmpMode=user
      Environment=XDG_SESSION_TYPE=wayland XDG_SEAT=seat0 XDG_VTNR=7 WLR_RENDERER=pixman WLR_NO_HARDWARE_CURSORS=0
      ExecStartPre=+/usr/bin/chvt 7
      ExecStart=/usr/bin/labwc -s "foot"
      Restart=on-failure
      [Install]
      WantedBy=multi-user.target
runcmd:
  - systemctl enable session.service
  - systemctl disable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer
  - touch /provisioned
  - poweroff
EOF
echo 'instance-id: better-sudo' > meta-data
genisoimage -quiet -output seed.iso -volid cidata -joliet -rock user-data meta-data
timeout 900 qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 3072 -display none -vga none -device virtio-gpu-pci \
  -drive file=build.qcow2,if=virtio,cache=unsafe -drive file=seed.iso,if=virtio,format=raw,readonly=on \
  -nic user,model=virtio-net-pci -serial file:provision.log -monitor none
mv build.qcow2 provisioned.qcow2
