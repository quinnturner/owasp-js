# OWASP

Typed security events for Node.js and TypeScript, based on the
[OWASP Application Logging Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html).

The vocabulary gives every security-relevant event a standard name, level and set of fields.
That makes logs comparable across services and lets a SIEM alert on the same terms everywhere.
This package makes the vocabulary practical to use: typed events, the cheat sheet's level for each
event, injection-safe values, and a small adapter for pino, winston, or any other logger.

**You can use any logger.** This package only builds the event string and picks the level.

## Install

```bash
npm install owasp
# yarn add owasp
# pnpm install owasp
# bun install owasp
```

## Quick start

```ts
import { authn_login_fail, createSecurityLogger } from "owasp/vocab";
import pino from "pino";

const security = createSecurityLogger(pino());

security.emit(authn_login_fail(userId), { requestId }, "Login failed");
// pino.warn({ requestId, event: "authn_login_fail:joebob1" }, "Login failed")
```

The event level comes from the cheat sheet: `INFO` events go to `info`, `WARN` to `warn`, and
`CRITICAL` to `error` by default. Set `{ critical: "fatal" }` if you want pino's highest level.

The message is optional; if you omit it, the event string is used. That keeps message-first
loggers from receiving `undefined`.

### Any other logger

For a logger whose methods take `(message, meta)`, such as winston, pass a writer:

```ts
import { createSecurityLogger } from "owasp/vocab";
import winston from "winston";

const security = createSecurityLogger((level, record, message) => {
  winston.log(level, message, record);
});
```

The tested integrations:

| Logger  | Integration                                                  |
| ------- | ------------------------------------------------------------ |
| pino    | `createSecurityLogger(pino())`                               |
| bunyan  | `createSecurityLogger(bunyan.createLogger({ name: "app" }))` |
| winston | writer: `logger.log(level, message, record)`                 |
| log4js  | writer: `logger.log(level, message, record)`                 |

Or skip the adapter entirely:

```ts
import { authn_login_fail } from "owasp/vocab";

logger.warn({ event: authn_login_fail(userId) }, "Login failed");
```

### Levels

`createSecurityLogger` uses the same map you can import directly:

```ts
import { EVENT_LEVELS, levelOf } from "owasp/vocab";

levelOf("authn_login_fail:joebob1"); // "WARN"
levelOf("upload_validation:file.png,clamav,FAILED"); // "CRITICAL"
EVENT_LEVELS.authn_login_success; // "INFO"
```

## What you get

- **The full vocabulary.** 57 typed events covering authentication, authorization, sessions,
  input validation, malicious behavior, privilege changes, sensitive data, file uploads, MCP,
  and system events.
- **The level, in code.** No more reading the cheat sheet to decide between `warn` and `error`.
- **Injection-safe values.** Commas, percent signs, newlines and other control characters are
  percent-encoded so a user ID cannot forge a log line or break the event format.
- **A tiny adapter.** Works with pino, bunyan, console, and similar `(record, message)` loggers;
  a writer callback covers winston, log4js, and the rest.
- **Zero runtime dependencies.** Only the JavaScript runtime; nothing else in your supply chain.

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

```ts
import { Router } from "express";
import { authn_login_fail, authn_login_success, createSecurityLogger } from "owasp/vocab";

import { rootLogger } from "../logger.js";

const router = Router();

router.post("/login", async (req, res) => {
  const { userId, password } = req.body;
  const security = createSecurityLogger(rootLogger.child({ requestId: req.requestId }));

  const user = await getUserById(userId);
  if (!user || !(await checkPassword(user.password, password))) {
    security.emit(authn_login_fail(userId), { userId }, "Login failed");
    return res.status(401).send("Invalid username or password.");
  }

  security.emit(authn_login_success(userId), { userId }, "Login succeeded");
  return res.status(200).send(toUserResponse(user));
});

export default router;
```

This is deliberately short. Authentication is complex; use it as a baseline, not a complete
implementation.

> [!TIP]
> IntelliSense shows which events are available, what level to log them at, and which parameters
> they take.
> ![VSCode IntelliSense](https://raw.githubusercontent.com/quinnturner/owasp-js/main/docs/assets/authn_login_fail.png)

> [!IMPORTANT]
> Logging events is not enough to secure an application. Monitor them and act when necessary.
> [Example Datadog and Kibana queries are in the monitoring guide](https://github.com/quinnturner/owasp-js/blob/main/docs/vocab-monitoring.md).

## Migrating from v2

Version 3 is intentionally breaking:

- **`owasp/dom` is removed.** It had no users, and DOMPurify, helmet and the platform's
  `noopener`/`noreferrer` support cover that ground. If you used `openPopup`, pass
  `noopener,noreferrer` to `window.open` directly.
- **Event values are percent-encoded.** Values containing `%`, `,`, control characters or Unicode
  line separators now appear encoded. This is the log-injection fix; ordinary values are unchanged.
- **`malicious_excess404` is now `malicious_excess_404`**, matching the cheat sheet's event
  heading.

The `owasp/vocab` import path and all event function names are otherwise unchanged.

## Contributing

Contributions are welcome!

```bash
bun install
```

Ensure linting, formatting, and tests pass before submitting a PR.

```bash
bun run check
bun test # let's keep the test coverage at 100%!
```
