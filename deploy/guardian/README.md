# Running a guardian server

A guardian holds one share of every record key (2 of 3 are needed to read). It runs `guardian/server.js` with no dependencies on Node 20+, listens on localhost, and sits behind a TLS proxy.

## Owner side

```
MNEMOWARD_LOG=https://mnemoward.org/log/dev MNEMOWARD_LOG_TOKEN=... \
MNEMOWARD_GUARDIANS=http://127.0.0.1:7801,https://mnemoward.org/guardian/2,https://g3.mnemoward.org \
node mcp/cli.js init
```

`init` writes `vault/guardian-setup/guardianN.json` (mode 0600). Each file holds the owner's public key and the trust anchors (log key, witness keys, quorums). Since v0.3.1 it holds no owner audit key. Copy each file to its machine only, over SSH.

## Guardian machine

```
useradd --system --home /var/lib/mnemoward-guardian --shell /usr/sbin/nologin mw-guardian
install -d -o mw-guardian -g mw-guardian -m 700 /var/lib/mnemoward-guardian
# code in /opt/mnemoward-guardian (src/, guardian/), Node in /opt/node
sudo -u mw-guardian env MNEMOWARD_GUARDIAN_DIR=/var/lib/mnemoward-guardian \
  /opt/node/bin/node /opt/mnemoward-guardian/guardian/server.js init /var/lib/mnemoward-guardian/setup.json
shred -u /var/lib/mnemoward-guardian/setup.json
echo PORT=7802 > /etc/mnemoward-guardian.env
cp mnemoward-guardian.service /etc/systemd/system/ && systemctl enable --now mnemoward-guardian
```

Put it behind TLS, for example Caddy: `handle_path /guardian/2/* { reverse_proxy 127.0.0.1:7802 }` or a host of its own (`g3.mnemoward.org { reverse_proxy 127.0.0.1:7803 }`). On a laptop, run it with launchd or systemd --user on 127.0.0.1 only.

## Then, on the owner side

```
node mcp/cli.js guardians-connect   # learns each guardian key, sets peers, deletes setup files
node mcp/cli.js guardians           # status of every guardian
```

## What a guardian can and cannot do

- It accepts shares, grants, revokes and forgets only with a fresh signature by the owner key.
- It releases its share only for a request included under a witnessed checkpoint, after applying every forget its peers logged.
- It reads the public log by itself and has no write token: the owner's device logs its forget statements.
- It never sees a record. It holds no owner audit key (since v0.3.1): it sees the requests it serves (agent, record IDs, purpose, time), not the owner's access history. Since v0.3.2 it checks with the agent's one-time secret that each audit copy is the request sealed to the owner.
