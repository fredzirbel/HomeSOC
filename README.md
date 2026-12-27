<div align="center">

# HomeSOC Platform

**Live homelab telemetry pipeline for detection engineering and SOC automation practice.**

![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/runtime-Docker-2496ED?logo=docker&logoColor=white)
![Elastic](https://img.shields.io/badge/backend-Elasticsearch-005571?logo=elasticsearch&logoColor=white)
![Status](https://img.shields.io/badge/status-active-success)
[![CI](https://github.com/fredzirbel/homesoc-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/fredzirbel/homesoc-platform/actions/workflows/ci.yml)

</div>

---

HomeSOC collects Proxmox syslog and Suricata EVE alerts through Logstash.
The API runs a persistent observer for new Proxmox records. Analysts can preview
detections without writing events or sending notifications.

## Detection coverage

| Rule | Signal | Where it runs |
| --- | --- | --- |
| HS-001 | Firewall login failure | Preview |
| HS-002 | Proxmox root authentication failure | Observer and preview |
| HS-003 | Privileged container indicator | Preview |
| HS-004 | Inbound firewall block | Preview |
| HS-005 | Windows Security event 4625 | Offline training |
| HS-006 | SSH password failure | Observer, preview and offline training |

The observer recognizes both the bundled Logstash syslog fields and parsed
host_name/program/message records. It checks the configured host every 15 seconds,
stores source references in Elasticsearch, and persists checkpoints in SQLite.
Suppression groups live matches by rule and host for 300 seconds by default.

**Migration:** Both POST endpoints now require a bearer token and return previews
only. indexed_event_id is null. The worker always marks local matches as dry runs.
Discord delivery is disconnected. Existing callers that rely on persisted replay
events or webhook delivery must adjust before upgrading.

## Quick start

You need a private Linux host with Docker Compose, 8 GB of memory and 64 GB of disk.
[Proxmox LXC deployment](docs/runbooks/proxmox-lxc-deployment.md) builds one.

1. Create the settings file. This fills in five random secrets:

   ```bash
   (umask 077 && cp .env.example .env)
   for name in ELASTICSEARCH_PASSWORD ELASTIC_PASSWORD KIBANA_SYSTEM_PASSWORD LOGSTASH_PASSWORD PREVIEW_TOKEN; do
     sed -i "s/^$name=$/$name=$(openssl rand -hex 24)/" .env
   done
   ```

   Then set `PROXMOX_HOST` to the name of your Proxmox node (what `hostname` prints there).

2. Start everything:

   ```bash
   docker compose up -d --build
   docker compose logs setup
   ```

   The last line of the setup log is `setup: done`. That step sets the passwords, gives
   each service its own account with only the rights it needs, and creates the two
   output indices.

3. [Forward your Proxmox logs](docs/runbooks/proxmox-log-forwarding.md) to port 5140.

4. Check the observer:

   ```bash
   curl -sS http://localhost:8000/health
   ```

   Before the first log arrives it answers `"worker":"waiting for the first Proxmox log"`.
   About 15 seconds after it, `"ok":true`.

5. Open Kibana. It only listens on the host itself, so use an SSH tunnel from your
   computer and open http://localhost:5601. Sign in as `elastic` with `ELASTIC_PASSWORD`.

   ```bash
   ssh -L 5601:localhost:5601 <user>@<HOMESOC_IP>
   ```

To try the rules without real logs, send the sample file to the preview route:

```bash
curl -fsS http://localhost:8000/replay \
  -H "Authorization: Bearer $(sed -n 's/^PREVIEW_TOKEN=//p' .env)" \
  -H "Content-Type: application/json" \
  --data @samples/sanitized-logs/sample-syslog.json
```

### Updating from an earlier version

Add `LOGSTASH_PASSWORD` to `.env` before you start the new version. Stored logs, alerts
and checkpoints stay. Three things change:

- The passwords in `.env` are applied at every start, also to `kibana_system` and `homesoc_runtime`
- Elasticsearch, Kibana and the API only listen on the host itself. Set `KIBANA_BIND=0.0.0.0`
  to keep Kibana open to your network
- Logstash uses its own account, which can only add logs

## Offline practice

With the Python dependencies available, pipe synthetic JSON lines into the
training command. It prints the line number and matching rule IDs. The first
example should match HS-005 and the second should return an empty list.

```bash
python -m apps.worker.training <<'EVENTS'
{"source":"windows","program":"Microsoft-Windows-Security-Auditing","event_id":4625}
{"source":"windows","program":"Microsoft-Windows-Security-Auditing","event_id":4624}
EVENTS
```

## Testing

```bash
python -m pip install -e ".[dev]"
python -m ruff check .
python -m mypy apps libs
python -m pytest -q
```

GitHub Actions runs the same quality gates, validates the Compose configuration, and
builds the API container on every pull request and every push to `main`.

## Safety

- Private RFC1918 IPs are masked as `x.x.x.x` during normalization
- `.env` is excluded from Git and the Docker build context
- The API container runs as a non-root user
- Each service has its own Elasticsearch account. Logstash can add logs, but not read,
  change or delete them. The administrator account is only for you and the setup step
- Only port 5140 is open to the network. Syslog has no password and no encryption, so
  limit that port to your log sources with a firewall
- Preview requests and offline training do not write to Elasticsearch

## Documentation

- `docs/architecture/homelab-inventory.md`
- `docs/architecture/mvp-architecture.md`
- `docs/runbooks/observer.md`
- `docs/runbooks/source-onboarding-checklist.md`
- `docs/runbooks/opnsense-syslog-setup.md`
- `docs/runbooks/proxmox-log-forwarding.md`
- `docs/runbooks/proxmox-lxc-deployment.md`

## Notes

- Backend is Elasticsearch via `elasticsearch-py`; Kibana provides the analyst UI.
- The API listens on port **8000**.
