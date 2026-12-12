# TryHackMe SOC Simulator: Phishing & Intrusion Investigations

Alert triage and incident investigations from TryHackMe's **SOC Simulator**, a live, timed SOC environment where alerts arrive in a queue and every one must be investigated, classified as a true or false positive, and closed with a case report.

All data comes from the simulator's training environment. No real organization, user or system is involved.

## Results

![Phishing Unfolding score: 36 total alerts, 12 closed, 11 true positives, 1 false positive](images/score-phishing-unfolding.png)

**Phishing Unfolding** (timed, 40 minutes, 36 alerts): I closed 12 alerts (11 true positives, 1 false positive) and escalated the main intrusion with a full attack chain. When time ran out, 24 alerts were still open. The main lesson was to triage faster: close clear false positives quickly and handle related alerts as a batch.

<p>
  <img src="images/dns-exfil-alert.png" width="49%" alt="nslookup.exe launched by PowerShell, sending base64 data to haz4rdw4re.io">
  <img src="images/escalation-report.png" width="49%" alt="Escalated case report with indicators and remediation">
</p>

More screenshots (Sentinel KQL results, Sysmon events, reputation checks) appear inside each investigation.

## What this shows

| Skill | Where |
|---|---|
| Alert triage by severity and time, correlating related alerts into one incident | [Phishing triage](investigations/01-phishing-triage.md), [Phishing Unfolding](investigations/02-phishing-unfolding.md) |
| Log analysis in **Microsoft Sentinel** with **KQL** (email, firewall and Sysmon logs) | [KQL queries](kql/queries.md) |
| Phishing analysis: sender and link checks, lookalike domains, URL/IP reputation | [Phishing triage](investigations/01-phishing-triage.md) |
| Endpoint analysis with **Sysmon**: parent-child process checks, PowerShell, reverse shells | [Phishing Unfolding](investigations/02-phishing-unfolding.md) |
| Detecting **DNS exfiltration** from base64-encoded subdomains | [Phishing Unfolding](investigations/02-phishing-unfolding.md) |
| True/false positive decisions, escalation and incident reports | [Report template](reports/case-report-template.md) |

**Tools:** Microsoft Sentinel (Log Analytics), KQL, Sysmon, firewall and email logs, TryDetectThis (the simulator's URL/IP/file reputation service), an employee directory for user-to-host mapping, and per-alert playbooks.

## The attack chain reconstructed in "Phishing Unfolding"

```mermaid
flowchart LR
    A["Phishing email<br/>'Important: Pending Invioce!'"] --> B["ZIP attachment<br/>ImportantInvoice-Febrary.zip"]
    B --> C["Shortcut disguised as PDF<br/>invioce.pdf.lnk"]
    C --> D["PowerShell<br/>-ExecutionPolicy Bypass"]
    D --> E["Recon<br/>PowerView.ps1"]
    D --> F["Reverse shell<br/>powercat → 2.tcp.ngrok.io:19282"]
    E --> G["Documents staged<br/>and zipped"]
    G --> H["DNS exfiltration<br/>nslookup base64-chunk.haz4rdw4re.io"]
```

Host **win-3450**, user **michael.ascot**. Escalated as a confirmed compromise with active data exfiltration. Full write-up in [02-phishing-unfolding.md](investigations/02-phishing-unfolding.md).

## Method used for every alert

1. **Pick** by severity, oldest first. Check for alerts close in time that may be one incident.
2. **Read** the alert: sender, recipient, links, hosts, IPs, process tree, event time (UTC).
3. **Reputation:** check URL, domain and IP. "Clean" only means "not known to be bad".
4. **Scope** in Sentinel: who else received it, and which other hosts show the same indicators?
5. **Impact** in Sentinel: did any host connect, execute or exfiltrate? Allowed or blocked?
6. **Verdict** first (is it malicious?), **impact** second (did it cause harm?). A blocked click is still a true positive.
7. **Report:** timeline in UTC, entities, evidence, escalation decision, remediation, indicators.

## Lessons learned

- **Event time vs ingestion time.** `TimeGenerated` is when Sentinel received a log; the event's own timestamp is when it happened. Timelines must use the event time, in UTC.
- **Verdict and impact are separate questions.** "Nobody clicked" or "the firewall blocked it" describes impact. The alert is still a true positive if the email or URL is malicious.
- **Topic proves nothing.** HR onboarding and parcel-delivery emails are common lures, and a legitimate vendor email can trigger the same rule. Decide on evidence: internal confirmation, domain history, link-to-sender match, reputation.
- **Shared infrastructure skews IP reputation.** A URL shortener's IP serves millions of links, so the URL verdict is the stronger evidence, and blocking should target the URL, not the IP.
- **Tune noisy rules narrowly.** Allowlist the exact verified domain or process path for that rule, never a whole category.

## Repository

```
investigations/
  01-phishing-triage.md      Sentinel phishing scenario: vendor email (FP), parcel scam + blocked click (TP)
  02-phishing-unfolding.md   Phishing → PowerShell → reverse shell → DNS exfiltration (TP, escalated)
kql/
  queries.md                 Reusable KQL for triage in Sentinel
reports/
  case-report-template.md    Case report structure used for every alert
images/                      Screenshots from the simulator (tenant IDs blurred)
```
