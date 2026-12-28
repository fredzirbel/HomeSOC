# Proxmox log forwarding to HomeSOC

These steps send the login and service logs of a Proxmox node to HomeSOC. They use
rsyslog, the usual Linux program for sending logs to another machine. Run them in a
root shell on the Proxmox node. Written for Proxmox VE 8 and 9 (Debian 12 and 13).

## 1. Install rsyslog

Debian [no longer installs it by default](https://www.debian.org/releases/bookworm/amd64/release-notes/ch-information.en.html#changes-to-system-logging)
since version 12.

```bash
apt update && apt install -y rsyslog
systemctl is-active rsyslog
```

The last command prints `active`.

## 2. Add the forwarding rule

Create `/etc/rsyslog.d/60-homesoc.conf` and replace `HOMESOC_IP`:

```conf
# Send login and service logs to HomeSOC
auth,authpriv.*  @HOMESOC_IP:5140;RSYSLOG_TraditionalForwardFormat
daemon.*         @HOMESOC_IP:5140;RSYSLOG_TraditionalForwardFormat
```

One `@` means UDP, two (`@@`) mean TCP. The last part is the line format that the
Logstash pipeline reads.

## 3. Check the file and restart

```bash
rsyslogd -N1
systemctl restart rsyslog
```

`rsyslogd -N1` ends without an error if the file is correct.

## 4. Check that logs arrive

```bash
logger -p authpriv.info "homesoc test from proxmox"
```

On the HomeSOC host, `curl -sS http://localhost:8000/health` shows `"ok":true` and a
growing `processed` number within 15 seconds. In Kibana Discover, the message is in `proxmox-*`.

## 5. Check that an alert appears

Try to sign in to the Proxmox node over SSH with a wrong password once. After about
15 seconds, `homesoc-alerts-observer-v1` holds an alert from rule HS-006.
