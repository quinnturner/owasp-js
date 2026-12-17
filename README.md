# OWASP-js

[![npm version](https://img.shields.io/npm/v/owasp.svg)](https://www.npmjs.com/package/owasp)
[![Test](https://github.com/quinnturner/owasp-js/actions/workflows/test.yml/badge.svg)](https://github.com/quinnturner/owasp-js/actions/workflows/test.yml)
[![License](https://img.shields.io/github/license/quinnturner/owasp-js.svg)](https://github.com/quinnturner/owasp-js/blob/main/LICENSE)

Type-safe security event logging for Node.js, based on the
[OWASP Application Logging Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html).

OWASP-js is an [OWASP Incubator project](https://owasp.org/projects/owasp-js). It is published on
npm as [`owasp`](https://www.npmjs.com/package/owasp).

## Why

Security logs are usually inconsistent: every service invents its own event names, levels and
fields, so dashboards and alerts stop working across services. OWASP publishes a standard
vocabulary; OWASP-js makes it practical in TypeScript with typed events, the cheat sheet's levels,
injection-safe values, and a small adapter for the logger you already use.

## What you get

- **The full vocabulary.** 57 typed events covering authentication, authorization, sessions,
  input validation, malicious behavior, privilege changes, sensitive data, file uploads, MCP,
  and system events.
- **The level, in code.** No more reading the cheat sheet to decide between `warn` and `error`.
- **The cheat sheet record.** `createSecurityRecord` builds `datetime`, `appid`, `event`, `level`,
  and the optional request fields; `parseEvent` splits and decodes parameters for pipelines.
- **OpenTelemetry without a dependency.** `toOtelLogRecord` maps a security record to a plain
  object you can pass to `@opentelemetry/api-logs`.
- **Injection-safe values.** Commas, percent signs, newlines and other control characters are
  percent-encoded so a user ID cannot forge a log line or break the event format.
- **A tiny adapter.** Works with pino, bunyan, console, and similar `(record, message)` loggers;
  a writer callback covers winston, log4js, and the rest.
- **Zero runtime dependencies.** Only the JavaScript runtime; nothing else in your supply chain.

## Install

```bash
npm install owasp
# yarn add owasp
# pnpm install owasp
# bun install owasp
```

The quick start uses pino; install it with `npm install pino` if it is not already in your
project.

## Quick start

```ts
import { authn_login_fail, createSecurityLogger } from "owasp/vocab";
import pino from "pino";

const security = createSecurityLogger(pino(), { appid: "checkout-api" });

security.emit(
  authn_login_fail("joebob1"),
  { requestId: "req-1", source_ip: "203.0.113.7" },
  "Login failed",
);
// pino.warn({
//   datetime: "2026-12-17T02:00:00.000Z",
//   appid: "checkout-api",
//   level: "WARN",
//   requestId: "req-1",
//   source_ip: "203.0.113.7",
//   event: "authn_login_fail:joebob1",
// }, "Login failed")
```

`createSecurityLogger` picks the logger method from the cheat sheet's level: `INFO` goes to
`info`, `WARN` to `warn`, and `CRITICAL` to `error` by default. Set `{ critical: "fatal" }` if you
want pino's highest level. Pass `{ appid }` to include `datetime`, `appid`, and `level` on every
emit. If you omit the message, the event string is used.

> [!TIP]
> IntelliSense shows which events are available, what level to log them at, and which parameters
> they take.
> ![VSCode IntelliSense](https://raw.githubusercontent.com/quinnturner/owasp-js/main/docs/assets/authn_login_fail.png)

## Logger integrations

The adapter supports two shapes. Object-first loggers take the logger directly; message-first
loggers use a writer.

| Logger  | Integration                                                  |
| ------- | ------------------------------------------------------------ |
| pino    | `createSecurityLogger(pino())`                               |
| bunyan  | `createSecurityLogger(bunyan.createLogger({ name: "app" }))` |
| winston | writer: `logger.log(level, message, record)`                 |
| log4js  | writer: `logger.log(level, message, record)`                 |

For winston and log4js:

```ts
import { createSecurityLogger } from "owasp/vocab";
import winston from "winston";

const security = createSecurityLogger((level, record, message) => {
  winston.log(level, message, record);
});
```

Or skip the adapter:

```ts
import { authn_login_fail } from "owasp/vocab";
import pino from "pino";

const logger = pino();
logger.warn({ event: authn_login_fail("joebob1") }, "Login failed");
```

## Levels

```ts
import { EVENT_LEVELS, levelOf } from "owasp/vocab";

levelOf("authn_login_fail:joebob1"); // "WARN"
levelOf("upload_validation:file.png,clamav,FAILED"); // "CRITICAL"
EVENT_LEVELS.authn_login_success; // "INFO"
```

`EVENT_LEVELS.upload_validation` is a resolver function because the level depends on the status
(`FAILED` is `CRITICAL`; otherwise `INFO`). Use `levelOf(event)` for the normalized level.

## Security records and parsing

```ts
import { authn_login_fail, createSecurityRecord, parseEvent, toOtelLogRecord } from "owasp/vocab";

const record = createSecurityRecord({
  appid: "checkout-api",
  event: authn_login_fail("joebob1"),
  source_ip: "203.0.113.7",
  description: "Login failed",
});
// { datetime, appid, event, level: "WARN", source_ip, description }

parseEvent(record.event);
// { name: "authn_login_fail", params: ["joebob1"] }
```

`createSecurityRecord` matches the cheat sheet's JSON shape. Use it when you build records
yourself; use `{ appid }` on `createSecurityLogger` when you want the same fields on every emit.

### OpenTelemetry

No OpenTelemetry packages are required. Map a record, then pass it to your OTel logger:

```ts
import { logs } from "@opentelemetry/api-logs";
import { authn_login_fail, createSecurityRecord, toOtelLogRecord } from "owasp/vocab";

const otel = logs.getLogger("checkout-api");
otel.emit(
  toOtelLogRecord(
    createSecurityRecord({
      appid: "checkout-api",
      event: authn_login_fail("joebob1"),
      source_ip: "203.0.113.7",
    }),
    "Login failed",
  ),
);
```

Attributes are flat scalars under `owasp.*` (OTLP-safe). `owasp.level` keeps the cheat sheet
value; CRITICAL maps to OTel ERROR severity.

## Event format and safety

Events use the format from the cheat sheet:

```txt
event:param1,param2,param3
```

Values are encoded before they are inserted:

| Input      | Output        | Why                            |
| ---------- | ------------- | ------------------------------ |
| `a,b`      | `a%2Cb`       | `,` is the parameter delimiter |
| `100%`     | `100%25`      | `%` is the escape character    |
| `a\nb`     | `a%0Ab`       | Newlines can forge log lines   |
| `a\u2028b` | `a%E2%80%A8b` | Unicode line separators        |

Ordinary values such as user IDs, emails, IPs and file paths are unchanged. Decode with
`decodeURIComponent` if you need the original value. `encodeValue` and `encodeList` are exported
if you build custom events.

Values are encoded, not redacted. **Never log secrets or sensitive personal data.** The
[Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
covers what to log, what not to log, and how to protect the log pipeline.

## Express example

See the [Express example](https://github.com/quinnturner/owasp-js/blob/main/docs/examples/express.md)
for a login route that emits the authentication events for missing credentials, unknown users,
wrong passwords, lockouts, success-after-failure, and session creation. It is illustrative;
authentication is more complex than a single route.

> [!IMPORTANT]
> Logging events is not enough to secure an application. Monitor them and act when necessary.
> See the [monitoring guide](https://github.com/quinnturner/owasp-js/blob/main/docs/vocab-monitoring.md)
> for validated queries and alert guidance, and the
> [OpenTelemetry example](https://github.com/quinnturner/owasp-js/blob/main/docs/examples/otel.md)
> for OTLP attribute mapping.

## Security

Please report vulnerabilities privately through
[GitHub Security Advisories](https://github.com/quinnturner/owasp-js/security/advisories/new).
See [SECURITY.md](https://github.com/quinnturner/owasp-js/blob/main/SECURITY.md) for details.

## Contributing

Contributions are welcome! See
[CONTRIBUTING.md](https://github.com/quinnturner/owasp-js/blob/main/CONTRIBUTING.md) for setup and
pull request expectations.

```bash
bun install
```

Ensure linting, formatting, and tests pass before submitting a PR.

```bash
bun run check
bun test # let's keep the test coverage at 100%!
```

Everyone involved is expected to follow the
[OWASP Code of Conduct](https://owasp.org/www-policy/operational/code-of-conduct).

## License

MIT
