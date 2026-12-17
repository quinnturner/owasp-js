# OpenTelemetry example

OWASP-js does not depend on OpenTelemetry. `toOtelLogRecord` returns a plain object that matches
what `@opentelemetry/api-logs` `Logger.emit` accepts: a body, severity, and scalar attributes.

```ts
import { logs } from "@opentelemetry/api-logs";
import {
  authn_login_fail,
  createSecurityLogger,
  createSecurityRecord,
  toOtelLogRecord,
} from "owasp/vocab";

const otel = logs.getLogger("checkout-api");

otel.emit(
  toOtelLogRecord(
    createSecurityRecord({
      appid: "checkout-api",
      event: authn_login_fail("joebob1"),
      source_ip: "203.0.113.7",
      request_uri: "/login",
      request_method: "POST",
      description: "Login failed",
    }),
    "Login failed",
  ),
);
```

To keep using `createSecurityLogger` with an OTel backend, pass a writer that builds a record from
the event string and your context:

```ts
const security = createSecurityLogger((method, record, message) => {
  otel.emit(
    toOtelLogRecord(
      createSecurityRecord({
        appid: "checkout-api",
        event: record.event,
        source_ip: typeof record.source_ip === "string" ? record.source_ip : undefined,
        description: typeof record.description === "string" ? record.description : undefined,
      }),
      message,
    ),
  );
});

security.emit(authn_login_fail("joebob1"), { source_ip: "203.0.113.7" }, "Login failed");
```

Attributes use the `owasp.*` prefix and stay scalars so they survive OTLP. Query examples:

- `owasp.event.name = "authn_login_fail"`
- `owasp.level = "CRITICAL"`
- `owasp.source_ip = "203.0.113.7"`

`owasp.level` keeps the cheat sheet value (`INFO` / `WARN` / `CRITICAL`). CRITICAL is mapped to
OTel severity ERROR (`severityNumber` 17) so backends that only understand OTel severities still
treat it as high priority.
