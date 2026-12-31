# Practice: investigate a made-up attack

One command sends made-up logs into your own HomeSOC. You follow them, write a one-page
incident report, and only then open the answer. Plan about an hour per case.

Nothing is attacked. The command only sends log text to your own Logstash, the program that
takes in the logs. The machines are called `practice-server` and `practice-firewall`, so
HomeSOC sends no phone message about them. All addresses come from
[ranges reserved for examples](https://www.rfc-editor.org/rfc/rfc5737).

## Before you start

- HomeSOC runs, and http://localhost:8000/health on the HomeSOC host shows `"ok":true`.
- You can open Kibana, the search page for the logs.
- Don't open `apps/practice/cases.py` or `tests/unit/test_practice.py`. They give the story away.

## Steps

1. Send a case. On the HomeSOC host, in the HomeSOC folder:

   ```bash
   docker compose exec homesoc-api python -m apps.practice 1
   ```

   It ends with `Done.` and the time span of the logs in UTC. Write that down.
   Without a number, the command lists the cases.

2. Wait one minute. HomeSOC checks for new logs every 30 seconds.
3. Check that it worked. In Kibana, open Discover, switch to
   [ES|QL](https://www.elastic.co/docs/explore-analyze/discover/try-esql) (the query language
   for logs) and set the time to the last 15 minutes. Run query 1 below. You should see logs.
4. Open the case and answer its questions: [case 1](case-1.md) or [case 2](case-2.md).
5. Copy the [report template](report-template.md) and write your report.
6. Open the answer at the end of the case and compare.

Then try to [write your own rule](write-a-rule.md).

**Running a case again:** HomeSOC does not repeat an alert about the same address for one hour,
and for a day after a port scan. The logs arrive every time. Set the time range in Kibana so
that you only see the newest run.

## The practice network

| Address | What it is |
| --- | --- |
| `192.0.2.20` | practice-server, a Debian server |
| `192.0.2.15` | Laptop of Anna, who looks after the server |
| `192.0.2.30` | NAS, a storage box. It has a job that copies files from the server |
| `198.51.100.7` | practice-firewall, its address on the internet |
| Other `198.51.100.x` and all `203.0.113.x` | Somewhere on the internet |

The events are squeezed into less than a minute. In real life they would take hours.

## Fields and starter queries

| Field | Meaning |
| --- | --- |
| `@timestamp` | When the log arrived. Kibana shows it in your time zone |
| `host_name` | The machine that wrote the log |
| `program` | The program that wrote it, for example `sshd-session` (SSH logins) or `filterlog` (firewall) |
| `message` | The text of the log |

1. Everything in order:

   ```esql
   FROM proxmox-*
   | WHERE STARTS_WITH(host_name, "practice-")
   | KEEP @timestamp, host_name, program, message
   | SORT @timestamp
   | LIMIT 500
   ```

2. Which programs wrote logs? Rare ones are often the interesting ones:

   ```esql
   FROM proxmox-*
   | WHERE STARTS_WITH(host_name, "practice-")
   | STATS logs = COUNT(*) BY host_name, program
   | SORT logs
   ```

3. Follow one address, account or word. Replace the text between the stars:

   ```esql
   FROM proxmox-*
   | WHERE STARTS_WITH(host_name, "practice-") AND message LIKE "*192.0.2.15*"
   | KEEP @timestamp, host_name, program, message
   | SORT @timestamp
   ```

4. SSH logins per address.
   [GROK](https://www.elastic.co/docs/reference/query-languages/esql/commands/grok) cuts
   fields out of a text:

   ```esql
   FROM proxmox-*
   | WHERE host_name == "practice-server" AND STARTS_WITH(program, "sshd")
   | GROK message "^(?<outcome>Failed|Accepted) %{DATA} from %{IP:source_ip} port"
   | WHERE outcome IS NOT NULL
   | STATS logs = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
       BY source_ip, outcome
   | SORT first_seen
   ```

One login writes several lines. They share the number in the field `pid` (process ID).
