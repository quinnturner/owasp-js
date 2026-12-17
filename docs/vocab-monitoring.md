# Monitoring OWASP vocabulary events

`owasp/vocab` gives every security event a standard name and level. Monitoring turns those events into signal: the same event names work across services, and the level tells you how urgently a human should respond.

This guide covers the event record, alert design, and copy-paste recipes for popular platforms. It is not a product endorsement. Vendor docs change; the queries below were checked against the linked documentation in December 2026.

## 1. The event record

Prefer emitting the cheat sheet record at the source. With `{ appid }` on `createSecurityLogger`,
or with `createSecurityRecord`, a record looks like this:

```json
{
  "datetime": "2026-12-11T16:00:00.000Z",
  "appid": "checkout-api",
  "event": "authn_login_fail:joebob1",
  "level": "WARN",
  "source_ip": "203.0.113.7",
  "requestId": "4c682970-ef75-4605-93f2-ab7cf5316d83"
}
```

For alerting, normalize it once in the pipeline (or at emit time with `parseEvent`):

| Field          | Source                                                           |
| -------------- | ---------------------------------------------------------------- |
| `event`        | Keep the full string from `owasp/vocab`.                         |
| `event.name`   | `parseEvent(event).name` — the part before the first `:`.        |
| `event.params` | `parseEvent(event).params` — split on `,`, then percent-decoded. |
| `level`        | Prefer the emitted `level`, or `levelOf(event)`.                 |
| `requestId`    | Your request/correlation ID.                                     |
| `source_ip`    | The client IP from the cheat sheet field, when there is one.     |

Values are percent-encoded so a comma, percent sign, newline or control character cannot break the event format or forge a log line. Decode once; do not decode twice.

`upload_validation` is the one conditional event: it is `INFO` for `PASSED`/`INCOMPLETE` and `CRITICAL` for `FAILED`. `levelOf("upload_validation:file.png,clamav,FAILED")` returns `CRITICAL`.

If you emit through OpenTelemetry, `toOtelLogRecord` already sets `owasp.event`, `owasp.event.name`,
`owasp.event.params`, and `owasp.level` as scalar attributes. Otherwise parse once in the log
pipeline, not in every query.

## 2. Severity and response

Use the level as the default response, then adjust for the event's meaning.

| Level       | Default response                                                                                         | Examples                                                                                                                                               |
| ----------- | -------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `INFO`      | Dashboard and retention. Do not page.                                                                    | `authn_login_success`, `session_created`, `upload_complete`, `upload_stored`                                                                           |
| `WARN`      | Rate-based alert to Slack or a ticket; investigate if it persists or correlates with a `CRITICAL` event. | `authn_login_fail`, `authn_login_lock`, `malicious_excess_404`, `malicious_csrf`, `malicious_csp_violation`, `mcp_*`, `sensitive_*`, `sys_*`, `user_*` |
| `CRITICAL`  | Page or open a high-priority incident immediately. Deduplicate.                                          | `authn_impossible_travel`, `authn_token_reuse`, `authz_fail`, `malicious_sqli`, `malicious_attack_tool`, `sequence_fail`, `session_use_after_expire`   |
| Conditional | `upload_validation`: `INFO` unless the status is `FAILED`.                                               | `upload_validation:file.png,clamav,FAILED`                                                                                                             |

Use `levelOf(event)` for the level. `EVENT_LEVELS` is the underlying map, but its `upload_validation` entry is a resolver function, not a static string.

### What not to alert on

- **Do not page on every `WARN`.** `authn_login_fail` is often a typo; one event is not an incident.
- **Do not page on `INFO`.** Success events, session creation, and normal uploads belong on dashboards.
- **Be careful with `malicious_csp_violation`.** In Report-Only mode it is noisy; alert only in enforced mode or send a daily digest.
- **Do not alert on `upload_validation` PASSED/INCOMPLETE.** Only `FAILED` is critical.
- **Do not alert on every `sensitive_read`.** Alert on volume anomalies or unusual users, not each read.

## 3. Alert design

### Alert on rates and patterns

For most `WARN` events, alert on a rate or a change from baseline, not a single occurrence:

```txt
authn_login_fail > 10 per user in 5m
authn_login_fail > 50 per IP in 5m
malicious_excess_404 > 50 per IP in 5m (adjust to your traffic)
mcp_resource_exhaustion > 3 per user in 10m
```

For `CRITICAL` events, alert on the first occurrence and deduplicate by user, IP or event for 5–15 minutes.

### Correlate

A single event is weak signal; a sequence is strong. Group and investigate by `event.name`, `user.id`, `source.ip`, and `requestId`:

- `authn_login_fail` × N, then `authn_login_fail_max` or `authn_login_lock` → credential attack.
- `authn_login_successafterfail` after many failures → suspicious success.
- `authn_impossible_travel` or `authn_token_reuse` → account takeover.
- `malicious_*` or `input_validation_*` followed by `authz_fail` → attack chain.
- `sensitive_*` or `privilege_permissions_changed` outside a change window → insider or compromised account.

### Operate it

- **Deduplicate and throttle.** Use the platform's grouping/`group by` and a throttle window; page once per incident, not once per event.
- **Retain enough.** Keep security events hot for at least 30–90 days and cold for a year or as required by policy. `INFO` audit events may need longer.
- **Protect the logs.** Append-only storage, restricted access, and tamper-evident retention. See the [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).
- **Never log secrets or sensitive personal data.** The package encodes values; it does not redact them.
- **Use UTC.** The cheat sheet's format expects ISO 8601 with a UTC offset.

## 4. Platform recipes

### Datadog

`event` is not a reserved Datadog attribute, so it needs the `@` prefix. Wildcards work outside quotes.

```txt
@event:malicious_direct_reference*
```

Log monitor query:

```txt
logs("@event:malicious_direct_reference*").index("*").rollup("count").last("5m") > 0
```

Group by `@user.id` and `@source.ip`; use a multi-alert. If the event only appears in the message rather than an attribute, use the full-text form `*:malicious_direct_reference*`.

Docs: [log search syntax](https://docs.datadoghq.com/logs/explorer/search_syntax/), [log monitors](https://docs.datadoghq.com/monitors/types/log/).

### Elastic / Kibana

ECS reserves the top-level `event` object, so do not index the OWASP string as `event`. Map it to `owasp.event` (or `event.original`) and derive `event.name`/`event.category` if you need ECS fields.

```txt
owasp.event: malicious_direct_reference*
```

KQL wildcards must not be inside quotes. For a security rule, use an Elastic Security custom query rule with this KQL and `severity: critical`; for a plain alert, use an Elasticsearch query rule with a count threshold over 5 minutes.

Docs: [KQL](https://www.elastic.co/docs/explore-analyze/query-filter/languages/kql), [Elastic Security rules](https://www.elastic.co/docs/solutions/security/detect-and-alert).

### Splunk

The package emits JSON, so extract the field before matching. `where` needs the `like()` function for wildcards; `%` is the multi-character wildcard.

```spl
index=your_index sourcetype=your_sourcetype
| spath event
| where like(event, "malicious_direct_reference:%")
```

If your JSON fields are already extracted, `event=malicious_direct_reference*` works without quotes.

Schedule the search every 5 minutes and trigger when results are greater than 0. In Splunk Enterprise Security, add it as a correlation search and throttle by `user.id`/`source.ip`.

Docs: [`spath`](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Spath), [`where` / `like`](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Where).

### Sentry Logs

Sentry Logs is the log product; Issue Alerts are separate. Use Explore → Logs, then Save as → Alert.

```txt
event:malicious_direct_reference*
```

Choose a static threshold (count > 0 over 5 minutes) and route the alert to Slack, PagerDuty or Opsgenie. Sentry's log retention depends on plan (7, 14 or 30 days), so forward security events to a SIEM if you need longer retention.

Docs: [Sentry Logs](https://docs.sentry.io/product/logs/), [alerts](https://docs.sentry.io/product/monitors-and-alerts/alerts/create-alerts/).

### New Relic

`event` is not reserved and `LIKE` uses `%` wildcards.

```sql
SELECT count(*) FROM Log
WHERE event LIKE 'malicious_direct_reference:%'
SINCE 5 MINUTES AGO
```

Create a NRQL alert condition with a static threshold greater than 0 over 5 minutes; group by `event`, `user.id` or `source.ip`.

Docs: [NRQL `LIKE`](https://docs.newrelic.com/docs/nrql/nrql-tutorials/nrql-tutorial-process-your-data), [log query syntax](https://docs.newrelic.com/docs/logs/ui-data/query-syntax-logs/).

## 5. Vendor-neutral: OpenTelemetry

OpenTelemetry events are log records with a static `event.name`; dynamic values belong in attributes. That maps naturally to this vocabulary:

| OWASP                        | OpenTelemetry                                                            |
| ---------------------------- | ------------------------------------------------------------------------ |
| `event.name`                 | `event.name` (for example, `authn_login_fail`)                           |
| Event parameters             | Attributes such as `user.id`, `source.ip`, `request.id`                  |
| Full event string            | Custom attribute `owasp.event` (for example, `authn_login_fail:joebob1`) |
| `INFO` / `WARN` / `CRITICAL` | Severity number `9` / `13` / `17` (`FATAL` is `21`)                      |

A normalized LogRecord looks like this (OTLP JSON field names):

```json
{
  "eventName": "authn_login_fail",
  "severityNumber": 13,
  "attributes": {
    "event.domain": "owasp",
    "user.id": "joebob1",
    "request.id": "4c682970-ef75-4605-93f2-ab7cf5316d83",
    "owasp.event": "authn_login_fail:joebob1"
  }
}
```

Do not put dynamic values in `event.name`; `authn_login_fail:joebob1` is not a valid event name under the OpenTelemetry event conventions. Emit these fields from your SDK or normalize them in the Collector, then send them to any backend. The event semantic conventions are still in Development status; confirm the field names for your SDK and Collector versions.

Docs: [semantic conventions for events](https://opentelemetry.io/docs/specs/semconv/general/events/), [log data model](https://opentelemetry.io/docs/specs/otel/logs/data-model/).

## 6. Grafana Loki

LogQL extracts the JSON field and applies a regex label filter:

```logql
{service_name="checkout-api"}
  | json
  | event=~"malicious_direct_reference:.*"
```

Alerting needs a metric query, not a raw log query:

```logql
sum(count_over_time({service_name="checkout-api"}
  | json
  | event=~"malicious_direct_reference:.*" [5m])) > 0
```

Adjust the stream selector to your Loki labels. Use Grafana Alerting with a 5-minute evaluation group and route through a contact point.

Docs: [LogQL](https://grafana.com/docs/loki/latest/query/), [alerting with logs](https://grafana.com/tutorials/create-alerts-with-logs/).

## 7. Detection as code: Sigma

Sigma rules are portable across Datadog, Elastic, Splunk, Sentinel and other backends. Keep the rule generic and map the field names in your pipeline.

```yaml
title: OWASP authn_impossible_travel
id: 0f0b2a2e-2c3d-4a1b-9c4e-5f6a7b8c9d0e
status: experimental
description: Detects an OWASP authn_impossible_travel event.
author: OWASP-js
date: 2026-12-11
logsource:
  category: application
detection:
  keywords:
    - "authn_impossible_travel"
  condition: keywords
level: critical
tags:
  - attack.initial_access
```

Application rules are keyword rules because application logs are often raw text. If your pipeline emits a normalized `event.name` field, replace `keywords` with a `selection` on that field and adjust the field name for your converter (`owasp.event`, `event_name`, etc.).

Highest-value rules to start with:

- `authn_impossible_travel`
- `authn_token_reuse`
- `authn_password_change_fail`
- `authz_fail`
- `input_validation_discrete_fail`
- `malicious_attack_tool`
- `malicious_cors`
- `malicious_direct_reference`
- `malicious_sqli`
- `sequence_fail`
- `session_use_after_expire`
- `upload_validation` with `FAILED`

Use `sigma-cli` or pySigma to convert the rules to your backend, and test them against synthetic events before enabling paging.

Docs: [Sigma rules](https://sigmahq.io/docs/basics/rules.html), [pySigma](https://sigmahq-pysigma.readthedocs.io/).

## 8. Appendix: Sumo Logic

The search is valid; the alert is a Monitor, not an `if` block in the query.

```txt
_sourceCategory=your/source/category
| json field=_raw "event"
| where event matches "malicious_direct_reference:*"
| count by event
```

Save it as a Monitor and trigger when the count is greater than 0 over 5 minutes. Configure the notification channel on the Monitor.

Docs: [JSON operator](https://help.sumologic.com/docs/search/search-query-language/parse-operators/parse-json-formatted-logs/), [`matches`](https://help.sumologic.com/docs/search/search-query-language/search-operators/matches), [monitors](https://www.sumologic.com/help/docs/alerts/monitors/create-monitor/).

## 9. Appendix: cloud-native logs

These are starting points; adjust table and field names to your ingestion pipeline.

**AWS CloudWatch Logs Insights**

```txt
fields @timestamp, event
| filter event like /^malicious_direct_reference:/
| stats count() by bin(5m)
```

**Google Cloud Logging**

```txt
jsonPayload.event=~"^malicious_direct_reference:"
```

**Microsoft Sentinel**

```kusto
OWASP_CL
| where event_s startswith "malicious_direct_reference:"
| summarize count() by bin(TimeGenerated, 5m)
```

## 10. Pre-production checklist

- Send one synthetic event for each level and confirm the expected route (dashboard, Slack, page).
- Parse `event.name` and `event.params`; verify percent-decoding and that a comma/newline in a value is not treated as a delimiter.
- Confirm `upload_validation` `FAILED` is `CRITICAL` and `PASSED`/`INCOMPLETE` is `INFO`.
- Verify deduplication, grouping and throttle windows.
- Check retention, access controls, and that secrets/PII are not logged.
- Add a runbook link to every paging alert: what happened, what to check, and how to contain it.
- Test the rule against benign traffic before enabling paging.

## References

- [OWASP Logging Vocabulary Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [OpenTelemetry event semantics](https://opentelemetry.io/docs/specs/semconv/general/events/)
- [Datadog log search](https://docs.datadoghq.com/logs/explorer/search_syntax/) · [log monitors](https://docs.datadoghq.com/monitors/types/log/)
- [Elastic KQL](https://www.elastic.co/docs/explore-analyze/query-filter/languages/kql)
- [Splunk `spath`](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Spath) · [`where`](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Where)
- [Sentry Logs](https://docs.sentry.io/product/logs/)
- [New Relic log query syntax](https://docs.newrelic.com/docs/logs/ui-data/query-syntax-logs/)
- [Sumo Logic JSON](https://help.sumologic.com/docs/search/search-query-language/parse-operators/parse-json-formatted-logs/) · [`matches`](https://help.sumologic.com/docs/search/search-query-language/search-operators/matches)
- [Grafana Loki LogQL](https://grafana.com/docs/loki/latest/query/)
- [Sigma](https://sigmahq.io/docs/basics/rules.html)
