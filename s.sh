#!/bin/bash
# dinter: Nimbus quick sync + Nethermind/Nimbus services (steps D, E, F)
set -e

# eth user needs a writable home for .NET (Nethermind) to unpack files
sudo mkdir -p /home/eth && sudo chown eth:eth /home/eth

# D. Nimbus quick sync from checkpoint (skipped if already done)
if [ ! -d /var/lib/eth/nimbus/db ]; then
  sudo -u eth nimbus_beacon_node trustedNodeSync --network=mainnet --data-dir=/var/lib/eth/nimbus --trusted-node-url=https://mainnet.checkpoint.sigp.io --backfill=false
fi

# E1. Nethermind service
sudo tee /etc/systemd/system/nethermind.service > /dev/null <<'UNIT'
[Unit]
Description=Nethermind
After=network-online.target

[Service]
User=eth
ExecStart=/usr/bin/nethermind --config mainnet --data-dir /var/lib/eth/nethermind --log-dir /var/lib/eth/nethermind/logs --JsonRpc.JwtSecretFile /var/lib/eth/jwt.hex
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT

# E2. Nimbus service
sudo tee /etc/systemd/system/nimbus.service > /dev/null <<'UNIT'
[Unit]
Description=Nimbus
After=network-online.target

[Service]
User=eth
ExecStart=/usr/local/bin/nimbus_beacon_node --network=mainnet --data-dir=/var/lib/eth/nimbus --el=http://127.0.0.1:8551 --jwt-secret=/var/lib/eth/jwt.hex --rest
Restart=always
RestartSec=10
RestartPreventExitStatus=129

[Install]
WantedBy=multi-user.target
UNIT

# F. Start both now and on every boot
sudo systemctl daemon-reload
sudo systemctl enable --now nethermind nimbus
echo "Started. Watch Nimbus with: sudo journalctl -fu nimbus"
