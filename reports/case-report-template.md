# Case report template

Used for every alert. One line per fact; write only what was checked.

```
Time of Activity:
- YYYY-MM-DD HH:MM:SS UTC – [event]
- YYYY-MM-DD HH:MM:SS UTC – [event]

List of Affected Entities:
- Host / user: [hostname, user, IP]
- Email: [sender] → [recipient]
- Domain / URL: [domain], [full URL]
- Process: [name (PID)], parent [name (PID)], path
- Related alerts: [IDs]

Reason for Classifying as [True/False] Positive:
- [What the key evidence shows, with who and when]
- [Reputation results, including any that disagree]
- [Scope: who else received it / which other hosts]
- [Impact: connections allowed or blocked, processes executed]

Reason for Escalating the Alert:
- [Yes: confirmed compromise, active access or data loss / No: contained, low risk]

Recommended Remediation Actions:
- [Block URL or domain, isolate host, reset credentials, purge email, tune rule]

List of Attack Indicators:
- [Domains, URLs, IPs, file names, hashes, sender addresses – exactly as observed]
```

## Weak vs strong evidence

- Weak: "HR sent an email around that time."
- Strong: "At 01:04:26 UTC, HR (h.harris) emailed IT confirming hrconnex.thm is the company's new third-party HR partner and that new hire J. Garcia was expecting this email."

## Short form for clear false positives

```
Time: 2026-12-09 01:11:10 UTC
Entities: win-3459, TrustedInstaller.exe (PID 3577), parent services.exe
Reason: Legitimate Windows service – correct name, genuine path (C:\Windows\servicing\), expected parent, no unusual arguments. Tune rule.
```
