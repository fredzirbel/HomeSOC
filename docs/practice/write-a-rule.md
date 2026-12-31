# Write your own rule

One file in the folder `rules` is one rule. Every 30 seconds HomeSOC runs its query, and each
result row becomes an alert.

## Steps

1. Write the query in Kibana (Discover, ES|QL) until it shows what you want and nothing else.
   Leave the two names `?_tstart` and `?_tend` in it.
   [Kibana fills them in](https://www.elastic.co/docs/explore-analyze/query-filter/languages/esql-kibana)
   from the time you picked, HomeSOC from `window_minutes`.
2. Copy a rule that is close, for example `HS-006-password-guessing.toml`, to
   `HS-101-my-rule.toml`. Change the fields and paste your query.
3. On the HomeSOC host, in the HomeSOC folder:

   ```bash
   docker compose restart homesoc-api homesoc-page
   ```

4. Wait a minute, then check:

   ```bash
   curl -sS http://localhost:8000/health
   ```

   `"broken_rules":[]` means that every query runs. If your rule is listed, or if there is no
   answer at all, `docker compose logs --tail 20 homesoc-api` shows the reason.
5. Send test logs and look for your alert. HomeSOC only looks back `window_minutes`, so send them
   after the restart.

## The fields

| Field | Meaning |
| --- | --- |
| `id`, `name` | Number and title. Every id must be different |
| `severity` | `low`, `medium` or `high`. High alerts go to your phone |
| `technique` | Numbers from the [MITRE ATT&CK](https://attack.mitre.org/) list, for example `["T1110.001"]` |
| `window_minutes` | How far each check looks back, at least 10 |
| `quiet_minutes` | How long HomeSOC stays quiet about the same thing |
| `key` | The columns that make two results "the same thing" |
| `sentence` | The text of the alert. `{failures:time}` becomes "7 times" |
| `why`, `next_steps` | Help for the person who reads the alert |
| `query` | The query |

The query must return `host`, `last_seen` (time of the last log) and every column that you use in
`key` and `sentence`. Good to have: `first_seen`, `source_ip` and `account`.

## Exercises

This sends test logs for all three. Some are there to trick a rule that is too simple:

```bash
docker compose exec homesoc-api python -m apps.practice 3
```

### A. Firewall login after many failures

HS-007 finds an SSH login after at least 5 failures. Do the same for the firewall's web page.
OPNsense writes these with the program `audit`:

```text
Successful login for user 'root' from: 192.0.2.10
Web GUI authentication error for 'root' from 192.0.2.10
```

<details><summary>Hint 1</summary>

Start with a copy of HS-007. Only the program, the GROK line and the two outcome texts change.

</details>
<details><summary>Hint 2</summary>

The two texts differ in two small places: `user` and the colon after `from`. In a
[GROK](https://www.elastic.co/docs/reference/query-languages/esql/commands/grok) pattern, `( ... )?`
marks a part that may be missing. The logs have a page name in front, so don't start with `^`.

</details>
<details><summary>Check your result</summary>

One row: `203.0.113.90` with 6 failures. `198.51.100.90` failed 6 times too, but never got in.

</details>

### B. Many addresses, one account

A careful attacker uses a new address for every guess. HS-006 counts per address and sees nothing.
Find accounts with failed SSH logins from at least 10 addresses.

<details><summary>Hint 1</summary>

HS-006 groups `BY source_ip`. What do you have to group by here, and what do you have to count?

</details>
<details><summary>Hint 2</summary>

[COUNT_DISTINCT](https://www.elastic.co/docs/reference/query-languages/esql/esql-functions-operators)
counts different values. There is no single `source_ip` in the result now, so take it out of
`key` and `sentence` too. In the sentence, write `{addresses} addresses`, because HomeSOC only
adds an "s" to make a plural.

</details>
<details><summary>Check your result</summary>

One row: `anna` with 12 addresses, or 14 if case 1 is in the same time range. `root` must not show
up: its test failures come from one or two addresses.

</details>

### C. Suricata alert plus port scan

Suricata looks into network traffic for known attack patterns. One alert alone is often noise.
Find addresses that have a Suricata alert **and** tried at least 10 blocked ports.
Suricata's logs are in `suricata-*`, with the fields `suricata.event_type`, `suricata.src_ip` and
`suricata.alert.signature` ([all fields](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html)).

<details><summary>Hint 1</summary>

One query can read both: `FROM proxmox-*,suricata-*`. The GROK line from HS-004 finds the
address and the port of a blocked packet. It is empty for Suricata's logs.

</details>
<details><summary>Hint 2</summary>

`COALESCE(a, b)` takes the first value that is not empty. Use it to get one address column out of
two. Then count ports and Suricata alerts side by side in one STATS.

</details>
<details><summary>Hint 3</summary>

"Unknown column suricata.src_ip" means that no Suricata log has ever arrived. Send the test logs
first.

</details>
<details><summary>Check your result</summary>

One practice row: `203.0.113.120` with 14 ports and 1 alert. `198.51.100.120` only has the alert,
`198.51.100.121` only the scan.

</details>
