# OPNsense log forwarding to HomeSOC

These steps send the firewall's logs to HomeSOC. They are done on the OPNsense web page.

1. Open **System, Settings, Logging**, tab **Remote**, and add a destination
   ([documentation](https://docs.opnsense.org/manual/settingsmenu.html#logging)):

   | Option | Value |
   | --- | --- |
   | Transport | TCP(4) |
   | Applications | `filterlog` (firewall), `audit` (logins), and `suricata` if you use it |
   | Hostname | Address of the HomeSOC host |
   | Port | `5140` |
   | RFC5424 | Off |
   | Suppress duplicate messages | Off, the rules count every message |

2. Save and apply.
3. For the port scan rule, open **Firewall, Settings, Advanced** and check under **Logging** that
   packets blocked by the default rule are logged
   ([documentation](https://docs.opnsense.org/manual/firewall_settings.html#logging)). Without
   them HS-004 has nothing to count.
4. For Suricata, turn on **Enable eve syslog output** in **Services, Intrusion Detection, Administration**.

**Check it:** sign out of OPNsense and enter a wrong password once. Within a minute the HomeSOC page
shows a low alert from HS-001, and the firewall is listed under "Log sources".

A busy firewall writes many logs. Watch the disk of the HomeSOC host during the first days, and
lower `LOG_DAYS` in `.env` if it fills up.
