# Observer setup and recovery

The container `homesoc-api` runs the observer (the worker that runs the rules) and answers
`/health`. The container `homesoc-page` shows the results. Run one of each.

## Accounts

`docker compose up` runs [setup.sh](../../infra/elasticsearch/setup.sh) first. It creates
what is missing and leaves existing indices alone.

| Account | May do |
| --- | --- |
| `homesoc_logstash` | Add logs to `proxmox-*` and `suricata-*` |
| `homesoc_runtime` | Read logs, add alerts, update its own status |
| `homesoc_page` | Read logs, alerts and status |
| `kibana_system` | Built in, used by Kibana itself |
| `elastic` | Administrator, only for you and the setup step |

The passwords come from `.env`. To change one, edit `.env` and run `docker compose up -d` again.
The exception is `elastic`: change it in Kibana first, then in `.env`.

## What /health says

```bash
curl -sS http://localhost:8000/health
```

| Field | Meaning |
| --- | --- |
| `ok` | The last check is less than 3 minutes old and every rule works |
| `worker` | `running`, or the reason why not |
| `checked_until` | Up to when the rules have seen the logs |
| `processed`, `last_seen` | Number of logs so far, and when the newest one arrived |
| `silent_sources` | Machines that stopped sending (rule HS-008). `ok` stays true, because HomeSOC itself works |
| `broken_rules` | Rules with a mistake. The other rules keep running |
| `notify_error` | Why the last phone message failed. The alert itself is stored |

An answer with `"ok":false` has the status code 503. `docker compose logs --tail 30 homesoc-api` says more.

## Phone messages

High alerts go to [ntfy](https://docs.ntfy.sh/publish/) if `NTFY_URL` is set in `.env`, for example
`https://ntfy.example.org/homelab`. Use `NTFY_TOKEN` if the topic needs a login. Give the token write
access to that topic only. After a change, run `docker compose up -d homesoc-api`.

## How alerts are counted

Every 30 seconds a rule looks at its last `window_minutes`. A result makes an alert, unless there
is already one with the same `key` columns within `quiet_minutes`. So a second attacker always makes
a new alert, and the same one doesn't fill the page.

The observer keeps its place in the index `homesoc-worker-status-v1`, so a restart loses nothing.
After a pause it checks the missed time in steps, up to one day back. Alerts are in
`homesoc-alerts-observer-v1`.

## How long logs stay

New daily indices are deleted after `LOG_DAYS` days
([index lifecycle management](https://www.elastic.co/docs/manage-data/lifecycle/index-lifecycle-management)).
Alerts stay. To change the time, edit `.env` and run `docker compose up -d`.
