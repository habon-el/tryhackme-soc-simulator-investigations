# Phishing triage in Microsoft Sentinel

**Scenario:** TryHackMe SOC Simulator, phishing alerts, Microsoft Sentinel as SIEM
**Date:** 2026-12-08 (all times UTC, from the log's event timestamp)

## Alert 8814: Inbound email containing suspicious external link (Medium) → False positive

**Alert:** email from `onboarding@hrconnex.thm` to new hire `j.garcia@thetrydaily.thm`, subject "Action Required: Finalize Your Onboarding Profile", link `https://hrconnex.thm/onboarding/15400654060/j.garcia`, no attachment.

**Investigation**

| Check | Result |
|---|---|
| Link domain vs sender domain | Match (`hrconnex.thm`); no shortener or lookalike |
| Reputation (TryDetectThis) | URL: CLEAN |
| Sentinel: all logs mentioning the domain | 3 emails, no firewall connections |
| Internal context | HR emailed IT confirming the vendor (below) |

KQL used:

```kql
tbl120825821_CL
| where * has "hrconnex.thm"
| sort by timestamp_s asc
```

![Microsoft Sentinel (Log Analytics) results: the onboarding email from onboarding@hrconnex.thm expanded, with HR's email to IT just above it (tenant ID blurred)](../images/sentinel-email-logs.png)

**Timeline**

| Time (UTC) | Event |
|---|---|
| 01:02:53 | hrconnex.thm sends onboarding email to j.garcia (alert fires) |
| 01:04:26 | HR (h.harris) emails IT (j.carter): J. Garcia has not received her onboarding email from hrconnex.thm, "our new third-party HR partner" |
| 01:08:52 | hrconnex.thm resends the identical email |

**Verdict:** false positive. HR confirmed the vendor in an internal email, the recipient was expecting it, the link matches the sender domain, there is no attachment, reputation is clean, and the duplicate is explained by the resend.

**Recommendation:** allowlist the exact domain `hrconnex.thm` for this rule. Lookalike domains will still alert.

## Alerts 8815 + 8816: Parcel-delivery phishing and a blocked click → True positive

Two alerts one minute apart, correlated into one incident.

**8815 (Medium, phishing):** email from `urgents@amazon.biz` to `h.harris@thetrydaily.thm` at 01:06:06, subject "Your Amazon Package Couldn't Be Delivered – Action Required", link `http://bit.ly/3sHkX3da12340`.

Red flags: `amazon.biz` impersonating Amazon (real domain `amazon.com`), sender name "urgents", generic "Dear Customer", 48-hour deadline, URL shortener hiding the destination, plain HTTP, and a personal parcel notice sent to a work mailbox.

**8816 (High, firewall):** at 01:07:20, source `10.20.2.17` → `67.199.248.11:80`, URL `http://bit.ly/3sHkX3da12340`, action **blocked** (rule: Blocked Websites).

**Correlation:** the employee directory maps `10.20.2.17` to h.harris (HR), the recipient of 8815. The user clicked the phishing link about 74 seconds after delivery, and the firewall blocked it.

| Reputation check | Result |
|---|---|
| URL `http://bit.ly/3sHkX3da12340` | MALICIOUS |
| IP `67.199.248.11` | MALICIOUS (see note) |
| Sender domain `amazon.biz` | CLEAN, outweighed by the malicious URL and impersonation |

![TryDetectThis reputation check: http://bit.ly/3sHkX3da12340 is MALICIOUS](../images/reputation-malicious.png)

Note: in real environments `67.199.248.11` belongs to bit.ly and serves every bit.ly link, so IP reputation is unreliable here. The URL verdict is the stronger evidence, and the block should target the URL, not the IP.

**Verdict:** both alerts are true positives. The block contained the click, but the email and URL are malicious.

**Remaining checks before closing:** who else received mail from `amazon.biz`, and whether `10.20.2.17` made any *allowed* connections around 01:07 (the blacklist only covers known threats). The scenario's time limit ended during these checks.

## What I would do differently

- Spent most of the time on the first alert. Following a fixed loop (read → reputation → scope → impact → verdict → short report) is faster.
- Initially used `TimeGenerated` (ingestion time) in a report; corrected to the event's own timestamp in UTC.
