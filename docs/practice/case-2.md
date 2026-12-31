# Case 2

**Your job:** HomeSOC shows new alerts for `practice-server`. Find out what happened and write a
one-page report. The [README](README.md) has the command, the network and queries to start with.

## Questions

1. Which address and which account are in the alerts? What do you know about them?
2. Look at the exact times of the failures. What do you notice?
3. What happened to this account shortly before the first failure?
4. What did the account do after it signed in?
5. Did anything change on the server after the login: accounts, passwords, services?
6. What is your verdict, how sure are you, and who would you ask?

Write your report before you go on.

<details>
<summary>Answer</summary>

**Verdict: very likely harmless.** A backup job kept using an old password. The alert was still
right to fire: from the outside, this looks just like a break-in.

### Timeline

| Step | What the logs show |
| --- | --- |
| 1 | Anna signs in from her laptop `192.0.2.15` and runs `sudo passwd nas-backup`. The password changes |
| 2 | `192.0.2.30`, the NAS, fails 12 times as `nas-backup`, once every 2.5 seconds |
| 3 | During the failures, Anna signs in again and reads the SSH log with `journalctl` |
| 4 | At the next beat, the same address signs in as `nas-backup`, and once more after that |
| 5 | Both sessions close at once. Nothing changes on the server |

### Clues

| Clue | This case | Guessing |
| --- | --- | --- |
| Address | A known device inside | Usually unknown |
| Accounts | One that really exists | Often many, some don't exist |
| Rhythm | Always the same pause | Often as fast as possible, but it can be slow and even |
| Before | The password was changed | Nothing |
| After | Same rhythm, no changes | New accounts, services or keys |

One clue alone proves nothing. Together they make a strong case.

### What HomeSOC saw and what it did not

- **Seen:** the guessing pattern (HS-006) and the login after it (HS-007). The rules count
  failures. They don't know that a password was changed before.
- **Not in the logs:** the change on the NAS. The NAS sends no logs, so "Anna fixed the job" is a
  conclusion and not a fact. A NAS under someone else's control could look the same.

### First actions

1. Ask Anna: did you change this password, and did you fix the job on the NAS? Ask in person or by
   phone. If her account was stolen, a message could be answered by the wrong person.
2. If she says yes, close the case as a false positive (an alert without an attack) and write down why.
3. If she says no, treat it as a break-in and start with the NAS.
4. Give the job an SSH key instead of a password. Then this can't happen again.

Don't switch off HS-007 because of this case. One question to Anna costs less than a missed break-in.

</details>
