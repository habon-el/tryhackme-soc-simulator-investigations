# KQL for alert triage in Microsoft Sentinel

In the simulator every log source lands in one custom table (`*_CL`) with a `datasource_s` column. The table name changes each run; replace `YOUR_TABLE_CL`.

## Find which table holds a value

```kql
search "haz4rdw4re.io"
```

The `$table` column shows where each match came from.

## See which log sources exist

```kql
YOUR_TABLE_CL
| summarize count() by datasource_s
```

## Everything about one domain, IP, user or host, in event order

```kql
YOUR_TABLE_CL
| where * has "hrconnex.thm"
| sort by timestamp_s asc
```

`where * has` searches every column, so it works before you know the column names.

## Scope: who received mail from a sender

```kql
YOUR_TABLE_CL
| where datasource_s == "email"
| where * has "amazon.biz"
| project timestamp_s, sender_s, recipient_s, subject_s, attachment_s
| sort by timestamp_s asc
```

## Impact: what one machine connected to

```kql
YOUR_TABLE_CL
| where datasource_s == "firewall"
| where * has "10.20.2.17"
| sort by timestamp_s asc
```

Look for anything **allowed** around the time of a blocked click.

## Everything one host did (Sysmon)

```kql
YOUR_TABLE_CL
| where datasource_s == "sysmon"
| where host_name_s == "win-3450"
| project timestamp_s, event_code_s, process_parent_name_s, process_name_s, process_command_line_s
| sort by timestamp_s asc
```

## Syntax reminders

- Every step after the table name starts with `|`.
- `==` compares; `=` assigns. Text values go in quotes.
- `has` matches a whole term; `contains` matches any substring.
- `_CL` marks a custom log table; `_s` a string column, `_d` a number.
- `TimeGenerated` is ingestion time. Build timelines from the event's own timestamp.
- Search the domain, not the full URL: with HTTPS the firewall sees the domain but not the path.
