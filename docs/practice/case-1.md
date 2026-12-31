# Case 1

**Your job:** HomeSOC shows new alerts for `practice-server` and `practice-firewall`. Find out
what happened and write a one-page report. The [README](README.md) has the command, the network
and queries to start with.

## Questions

1. Which address caused the alerts, and is it inside or outside the network?
2. Another address has a failed login too. Does it belong to the same story?
3. Was there a login after the failures? With which account?
4. What changed on the server after that login? Look at programs that wrote only a few logs.
5. Search for every new name you found. Does it show up again, and from which address?
6. What can the logs not tell you?

Write your report before you go on.

<details>
<summary>Answer</summary>

**Verdict: a real break-in.** Confidence: high. A stranger guessed the password of root, the
account that may do everything, and built two ways to come back.

### Timeline

| Step | What the logs show |
| --- | --- |
| 1 | `203.0.113.50` tries 14 closed ports on the firewall. Port 22 (SSH) is open: the firewall logs `pass` for it |
| 2 | The same address tries 15 passwords on 5 accounts: root, admin, test, anna, ubuntu |
| 3 | `192.0.2.15` fails once as anna and then signs in. That is Anna's own laptop and one typo, so it is harmless |
| 4 | `Accepted password for root from 203.0.113.50` |
| 5 | `useradd` creates the account `svc-sync` and adds it to the group `sudo`, so it may act as root. `chpasswd` sets its password |
| 6 | systemd, the program that starts services, reloads and starts `cache-sync.service`. The reload was requested from `session-41.scope`, the session that belongs to root's login |
| 7 | `svc-sync` signs in from a **new address**, `198.51.100.23`, with an SSH key |
| 8 | `svc-sync` runs `sudo cat /etc/shadow`. That file holds the password hashes (scrambled passwords) of all accounts |

### What HomeSOC saw and what it did not

- **Seen:** the port scan (HS-004), the guessing (HS-006) and the login after it (HS-007).
- **Logged, but no alert:** everything after the login. No rule watches new accounts or new
  services, and the second address had no failures, so HS-007 stayed quiet. You only find it by
  searching for `svc-sync`.
- **Not in the logs:** how the SSH key got onto the server, what `cache-sync.service` does,
  and whether data was copied.

### First actions

1. Take the server off the network, but leave it on. Memory and files are evidence.
2. Save the logs of the time span.
3. Close SSH to the internet on the firewall. Blocking one address is not enough, there were two.
4. Search all other machines for both addresses, `svc-sync` and `cache-sync`.
5. Change every password that was used on this server, also where it was reused. The hashes were read.
6. Install the server again from a clean source. With root, the stranger could change anything.
7. Afterwards, allow SSH logins with keys only
   ([`PasswordAuthentication no`](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html)).

Did you find the second address? If yes, very good. It is the easiest thing to miss.

Read more: [useradd](https://manpages.debian.org/trixie/passwd/useradd.8.en.html). For the report,
the MITRE ATT&CK numbers (a public list of attack methods) are T1110.001 password guessing,
T1136.001 new local account, T1543.002 systemd service and T1003.008 reading `/etc/shadow`.

</details>
