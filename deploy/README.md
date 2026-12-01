# Public dev log deployment

Configuration for the public dev log at `https://mnemoward.org/log/dev` (origin `mnemoward.org/log/dev`). No secrets are stored here.

## Components

- `mnemoward-log.service`: Tessera POSIX (`cmd/conformance/posix`, commit in `TESSERA_COMMIT`) on 127.0.0.1:2025, data in `/var/lib/mnemoward/log`, user `tessera`.
- `tessera-posix-interval.patch`: adds `--checkpoint_interval` and `--batch_max_age` (upstream: 1 s each). Since 01.12.2026 the service runs with 250 ms and 100 ms: a read through the live log takes about 0.46 s instead of 1.36 s (median of 3, `bench_remote.js`). It ran with 10 s checkpoints before. Witness cosigning has its own cadence: the client calls add-checkpoint at most once every 10 s (`witnessMinIntervalMs` in `src/remote.js`), which is the rate promised to the Witness Network.
- `mwkeygen.go`: generates the log's Ed25519 note key on the server (golang.org/x/mod/sumdb/note). The private key stays on the server (`/etc/mnemoward/log.key`, mode 600).
- `Caddyfile`: HTTPS via Let's Encrypt; the site from `site/` is served from `/var/www/mnemoward`; GET under `/log/dev/` (checkpoint, tile, tile/entries) with CORS `*`; `POST /log/dev/add` only with `Authorization: Bearer <token>`, everything else gets 403. The token is read from an environment file on the server.
- Host hardening: ufw (22, 80, 443), unattended-upgrades, SSH keys only.

Log verifier key:

```
mnemoward.org/log/dev+c8ef29ae+AbXhBnIL2KlmZp50+RePY+FkzfWk/X+P9SCUDxS06igZ
```

## Build

```
git clone https://github.com/transparency-dev/tessera && cd tessera
git checkout $(cat ../deploy/TESSERA_COMMIT) && git apply ../deploy/tessera-posix-interval.patch
mkdir -p cmd/mwkeygen && cp ../deploy/mwkeygen.go cmd/mwkeygen/main.go
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o tessera-posix ./cmd/conformance/posix
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o mwkeygen ./cmd/mwkeygen
```

## Check from outside

```
curl -s https://mnemoward.org/log/dev/checkpoint                                       # anyone
MNEMOWARD_LOG=https://mnemoward.org/log/dev MNEMOWARD_LOG_TOKEN=... node test_remote.js   # operator only, writes test entries
```

## Not yet

- External witnesses. Checkpoints are currently cosigned by local witnesses. Next: Tessera witness policy (`WithWitnesses`) once the log is on the Witness Network testing list.
- Backups. This is a dev log and may be reset.
