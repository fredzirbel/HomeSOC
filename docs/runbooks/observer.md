# Observer setup and recovery

The API runs one Linux worker using a file lock and SQLite. Keep one replica and one
Uvicorn process. The Compose volume at `/state` must be writable by UID 10001.
The API gets only its own credentials. Protect port 8000 with a trusted network or
TLS proxy. Compose binds it to the host itself. Keep collector and database ports private.

## What the setup step creates

`docker compose up` runs [setup.sh](../../infra/elasticsearch/setup.sh) before the
services that need it. It creates missing indices and leaves existing ones alone.

| Account | May do |
| --- | --- |
| `homesoc_logstash` | Add logs to `proxmox-*` and `suricata-*` |
| `homesoc_runtime` | Read `proxmox-*`, add alerts, update its own status |
| `kibana_system` | Built in, used by Kibana itself |
| `elastic` | Administrator, only for you and the setup step |

The passwords come from `.env`. To change one, edit `.env` and run
`docker compose up -d` again. The exception is `elastic`: change it in Kibana first,
then in `.env`. Both output indices have no replicas, which fits a single node.
Set `PROXMOX_HOST` to the exact hostname in your parsed records.

## Check operation

Forward Proxmox syslog and verify a matching index exists. Until then the API
returns 503 and retries. Check `GET /health` twice about 20 seconds apart.
The heartbeat should advance. Compare last_seen with the latest source arrival.
Processed includes skipped records. No matches alone cannot establish feed health.

In Kibana Discover, inspect `homesoc-worker-status-v1` for counters and
`homesoc-alerts-observer-v1` for matches. Follow input_index and input_id to the
source document. The observer timestamps processing separately from the collector.
Restrict dashboard read access separately. Plan retention for the alert index.

## Checkpoint semantics

A new install checks every log from the first one on. Where logs already exist,
first enrollment sets each existing index cursor to its latest visible sequence
number. New index UUIDs start from the beginning. The observer expects append-only
single-shard indices and increasing visible sequence numbers. Out-of-order visibility,
deletions or expired indices can leave gaps. A multi-shard input stops polling.
Errors retry after 2 to 60 seconds. A stale heartbeat or failed poll returns 503.

Stable alert IDs make retries idempotent. The committed cursor and per-host rule
suppression deadlines survive restarts. Preserve the volume when updating the API.
Stop the API before copying SQLite state. Losing the database causes fresh enrollment
and skips existing history. Suricata collection is independent of this worker.
