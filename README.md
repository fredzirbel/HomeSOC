# HomeSOC

Collects the logs of a home server and its firewall, looks for break-ins, and says in
plain sentences who did what, and from where.

[![CI](https://github.com/fredzirbel/HomeSOC/actions/workflows/ci.yml/badge.svg)](https://github.com/fredzirbel/HomeSOC/actions/workflows/ci.yml)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/page-dark.png">
  <img src="docs/images/page-light.png" alt="The HomeSOC page: one high alert, the log sources, the last hour and the list of alerts">
</picture>

## Try the demo

You only need Docker. The logs are made up, and nothing leaves your computer.

```bash
git clone https://github.com/fredzirbel/HomeSOC.git && cd HomeSOC
docker compose -f docker-compose.demo.yml up --build
```

Open http://localhost:8080. Ctrl+C stops it.

## How it works

1. Proxmox and OPNsense send their logs to **Logstash** on port 5140.
2. **Elasticsearch** stores them for 30 days.
3. The **worker** runs every rule every 30 seconds. High alerts can go to your phone through [ntfy](https://ntfy.sh).
4. The **page** shows alerts, log sources and rules. **Kibana** is the place to dig deeper.

One rule is one small file in [`rules`](rules) with a query in
[ES|QL](https://www.elastic.co/docs/reference/query-languages/esql), Elastic's query language.
The same query runs in Kibana, so you can try a change there first.

| Rule | Finds | Severity |
| --- | --- | --- |
| HS-001 | Wrong passwords on the OPNsense web page | Low, high from 5 failures |
| HS-002 | Wrong passwords for root on the Proxmox web page | Low, medium from 5 failures |
| HS-004 | One address that tries 10 or more closed ports | Medium |
| HS-006 | One address with 5 or more failed SSH logins in 10 minutes | Medium |
| HS-007 | **An SSH login after 5 or more failures from the same address** | High |
| HS-008 | A log source that went silent | Medium |

## Practice

- [Investigate a made-up attack](docs/practice/README.md): one command sends the logs, you write
  the incident report, then you compare it with the answer
- [Write your own rule](docs/practice/write-a-rule.md): three exercises with hints

## Install

You need a private Linux host with Docker Compose, 8 GB of memory and 64 GB of disk.
[Proxmox LXC deployment](docs/runbooks/proxmox-lxc-deployment.md) builds one. Run everything
below on that host (bash), in the HomeSOC folder.

1. Create the settings file with random passwords:

   ```bash
   (umask 077 && cp .env.example .env)
   for name in ELASTICSEARCH_PASSWORD ELASTIC_PASSWORD KIBANA_SYSTEM_PASSWORD LOGSTASH_PASSWORD PAGE_PASSWORD; do
     sed -i "s/^$name=$/$name=$(openssl rand -hex 24)/" .env
   done
   ```

2. Start everything:

   ```bash
   docker compose up -d --build
   docker compose logs setup
   ```

   The last line of the setup log is `setup: done`.

3. Send logs: [Proxmox](docs/runbooks/proxmox-log-forwarding.md),
   [OPNsense](docs/runbooks/opnsense-syslog-setup.md).

4. Check it:

   ```bash
   curl -sS http://localhost:8000/health
   ```

   Before the first log it answers `"worker":"waiting for the first log"`. About 30 seconds
   after it, `"ok":true`.

5. The page and Kibana only listen on the host itself. Open an SSH tunnel **on your own computer**:

   ```bash
   ssh -L 8080:localhost:8080 -L 5601:localhost:5601 <user>@<HOMESOC_IP>
   ```

   The page is at http://localhost:8080. Kibana is at http://localhost:5601, user `elastic`
   with `ELASTIC_PASSWORD` from `.env`.

### Updating from version 0.1

Take a backup first. Add `PAGE_PASSWORD` to `.env`, then run step 2. Stored logs and alerts stay.

- The `/replay` and `/ingest/syslog` addresses and `PREVIEW_TOKEN` are gone. The practice cases replace them
- Rules HS-003 (containers) and HS-005 (Windows) are gone, because no such logs arrive
- Logstash now stores `host_name`, `program` and `message`. The rules don't read logs stored under the old names
- Log indices created from now on are deleted after `LOG_DAYS` days. Older ones stay until you delete them
- Elastic goes from 9.3.1 to 9.5.9, which fixes
  [CVE-2026-114938](https://discuss.elastic.co/t/java4shell-remote-code-execution-rce-vulnerability-cve-2026-114938/391703).
  Elasticsearch can't go back to an older version without a backup

## Safety

- Every service has its own Elasticsearch account. Logstash can only add logs, the page can only read
- The page has no login. It listens on the host only and refuses foreign host names. Don't publish port 8080
- Alerts contain real addresses and account names. A phone message has only the rule and the machine
- Only port 5140 is open to the network. Syslog has no password and no encryption, so limit that
  port to your log sources with a firewall
- `.env` stays out of Git and out of the image. The containers don't run as root

## Limits

- Rules use the time at which a log arrived, not the time written inside it
- HS-006 counts per address. Guessing spread over many addresses is [exercise B](docs/practice/write-a-rule.md)
- HS-008 only knows machines that sent at least 100 logs in the last 7 days
- After a pause, the worker checks up to one day of missed logs

## Development

```bash
python -m pip install -e ".[dev]"
python -m ruff check . && python -m mypy apps libs && python -m pytest -q
```

The tests in `tests/elastic` run the real queries and need an empty Elasticsearch. They delete
what they create, so never point them at your own HomeSOC:

```bash
docker run --rm -d --name es-test -p 127.0.0.1:9201:9200 -e discovery.type=single-node \
  -e xpack.security.enabled=false -e ES_JAVA_OPTS="-Xms1g -Xmx1g" elasticsearch:9.5.9
TEST_ELASTICSEARCH_URL=http://localhost:9201 python -m pytest -q
docker stop es-test
```

More: [observer setup and recovery](docs/runbooks/observer.md).
