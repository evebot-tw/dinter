#!/bin/bash
# Install dinter's Command Ring status reporter (runs as user dtel every 45 s)
set -e
sudo install -m 755 dtel.py /usr/local/bin/dtel.py
sudo tee /etc/systemd/system/dtel.service > /dev/null <<'UNIT'
[Unit]
Description=dinter status report to Command Ring

[Service]
Type=oneshot
User=dtel
ExecStartPre=-+/usr/bin/chgrp dtel /sys/class/powercap/intel-rapl:0/energy_uj
ExecStartPre=-+/usr/bin/chmod g+r /sys/class/powercap/intel-rapl:0/energy_uj
ExecStart=/usr/bin/python3 /usr/local/bin/dtel.py
UNIT
sudo tee /etc/systemd/system/dtel.timer > /dev/null <<'UNIT'
[Unit]
Description=dinter status report every 45 s

[Timer]
OnBootSec=30
OnUnitActiveSec=45
AccuracySec=5

[Install]
WantedBy=timers.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now dtel.timer
sudo -u dtel /usr/bin/python3 /usr/local/bin/dtel.py
