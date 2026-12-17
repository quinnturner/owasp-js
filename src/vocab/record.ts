import { levelOf, type SecurityLevel } from "./levels.js";
import { parseEvent } from "./parse.js";

/**
 * Optional fields from the OWASP Application Logging Vocabulary record format.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#format
 */
export type SecurityRecordContext = {
  description?: string;
  useragent?: string;
  source_ip?: string;
  host_ip?: string;
  hostname?: string;
  protocol?: string;
  port?: string | number;
  request_uri?: string;
  request_method?: string;
  region?: string;
  geo?: string;
};

/**
 * The structured security record from the OWASP Logging Vocabulary Cheat Sheet.
 *
 * Required fields are always present. Optional cheat-sheet fields are omitted when unset.
 */
export type SecurityRecord = {
  datetime: string;
  appid: string;
  event: string;
  level: SecurityLevel;
} & SecurityRecordContext;

export type CreateSecurityRecordInput = SecurityRecordContext & {
  /** Application or component identifier from the cheat sheet. */
  appid: string;
  /** Full vocabulary event string, e.g. `authn_login_fail:joebob1`. */
  event: string;
  /**
   * Event time. Defaults to now. Accepts a `Date` or an ISO 8601 string.
   * The cheat sheet requires an ISO 8601 timestamp with a UTC offset.
   */
  datetime?: string | Date;
};

const CONTEXT_KEYS = [
  "description",
  "useragent",
  "source_ip",
  "host_ip",
  "hostname",
  "protocol",
  "port",
  "request_uri",
  "request_method",
  "region",
  "geo",
] as const satisfies readonly (keyof SecurityRecordContext)[];

/**
 * Format a time as ISO 8601 with a UTC offset (`Z` for UTC), as the cheat sheet requires.
 */
export function formatSecurityDatetime(value: string | Date = new Date()): string {
  if (typeof value === "string") {
    return value;
  }
  return value.toISOString();
}

/**
 * Build the structured OWASP security record for an event string.
 *
 * Looks up the cheat sheet level, sets `datetime` when omitted, and drops unset optional fields.
 *
 * @example
 * ```ts
 * createSecurityRecord({
 *   appid: "checkout-api",
 *   event: authn_login_fail("joebob1"),
 *   source_ip: "203.0.113.7",
 *   description: "Login failed",
 * });
 * // {
 * //   datetime: "2026-12-17T02:00:00.000Z",
 * //   appid: "checkout-api",
 * //   event: "authn_login_fail:joebob1",
 * //   level: "WARN",
 * //   source_ip: "203.0.113.7",
 * //   description: "Login failed",
 * // }
 * ```
 */
export function createSecurityRecord(input: CreateSecurityRecordInput): SecurityRecord {
  const level = levelOf(input.event);
  if (level === undefined) {
    throw new TypeError(`Unknown security event: ${input.event.split(":")[0]}`);
  }

  const record: SecurityRecord = {
    datetime: formatSecurityDatetime(input.datetime),
    appid: input.appid,
    event: input.event,
    level,
  };

  for (const key of CONTEXT_KEYS) {
    const value = input[key];
    if (value !== undefined) {
      record[key] = value as never;
    }
  }

  return record;
}

/**
 * OpenTelemetry Logs API shape (no OTel dependency). Pass the result to
 * `@opentelemetry/api-logs` `Logger.emit(...)`.
 *
 * Attribute values are scalars so they survive OTLP. Nested objects are not used.
 * The cheat sheet level stays in `owasp.level`; CRITICAL maps to OTel ERROR severity.
 */
export type OtelLogRecordLike = {
  body: string;
  severityText: "INFO" | "WARN" | "ERROR";
  /** OpenTelemetry severity number: INFO=9, WARN=13, ERROR=17. */
  severityNumber: 9 | 13 | 17;
  attributes: Record<string, string | number>;
};

const OTEL_SEVERITY = {
  INFO: { severityText: "INFO", severityNumber: 9 },
  WARN: { severityText: "WARN", severityNumber: 13 },
  CRITICAL: { severityText: "ERROR", severityNumber: 17 },
} as const satisfies Record<
  SecurityLevel,
  {
    severityText: OtelLogRecordLike["severityText"];
    severityNumber: OtelLogRecordLike["severityNumber"];
  }
>;

/**
 * Map a security record to a plain object for OpenTelemetry `Logger.emit`.
 *
 * Flattens cheat-sheet fields under the `owasp.*` attribute prefix and adds
 * `owasp.event.name` / `owasp.event.params` for querying without parsing at the sink.
 *
 * @example
 * ```ts
 * import { logs } from "@opentelemetry/api-logs";
 * import { authn_login_fail, createSecurityRecord, toOtelLogRecord } from "owasp/vocab";
 *
 * const otel = logs.getLogger("checkout-api");
 * const record = createSecurityRecord({
 *   appid: "checkout-api",
 *   event: authn_login_fail("joebob1"),
 *   source_ip: "203.0.113.7",
 * });
 * otel.emit(toOtelLogRecord(record, "Login failed"));
 * ```
 */
export function toOtelLogRecord(record: SecurityRecord, message?: string): OtelLogRecordLike {
  const parsed = parseEvent(record.event);
  const severity = OTEL_SEVERITY[record.level];
  const attributes: Record<string, string | number> = {
    "owasp.datetime": record.datetime,
    "owasp.appid": record.appid,
    "owasp.event": record.event,
    "owasp.level": record.level,
    "owasp.event.name": parsed.name,
  };

  if (parsed.params.length > 0) {
    attributes["owasp.event.params"] = parsed.params.join(",");
  }

  for (const key of CONTEXT_KEYS) {
    const value = record[key];
    if (value !== undefined) {
      attributes[`owasp.${key}`] = value;
    }
  }

  return {
    body: message ?? record.description ?? record.event,
    severityText: severity.severityText,
    severityNumber: severity.severityNumber,
    attributes,
  };
}
