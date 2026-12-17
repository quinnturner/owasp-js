import { levelOf } from "./levels.js";
import { formatSecurityDatetime } from "./record.js";

type LogMethod = (record: Record<string, unknown>, message?: string) => void;
type LogMethodName = "info" | "warn" | "error" | "fatal";

/**
 * A pino-, console- or similar-style logger: methods take `(record, message)`.
 * Winston-style `(message, meta)` loggers should use a writer function instead.
 */
export type SecurityLoggerTarget = Partial<Record<LogMethodName, LogMethod>>;

/**
 * Low-level writer for loggers whose method signature does not match `(record, message)`.
 */
export type SecurityLoggerWriter = (
  method: LogMethodName,
  record: { event: string } & Record<string, unknown>,
  message: string,
) => void;

export type SecurityLogger = {
  /**
   * Log a vocabulary event at the level from the OWASP cheat sheet.
   *
   * If `message` is omitted, the event string is used, so message-first loggers always get
   * a useful message.
   */
  emit(event: string, context?: Record<string, unknown>, message?: string): void;
};

export type SecurityLoggerOptions = {
  /**
   * Which logger method CRITICAL events use. Defaults to `error`; use `fatal` for pino's
   * highest level.
   */
  critical?: "error" | "fatal";
  /**
   * When set, each emit includes the cheat sheet's `datetime`, `appid`, and `level` fields
   * alongside your context and `event`.
   */
  appid?: string;
  /**
   * Clock used when `appid` is set. Defaults to `() => new Date()`. Useful in tests.
   */
  now?: () => Date;
};

const LEVEL_METHOD = { INFO: "info", WARN: "warn" } as const;

/**
 * Wrap a logger so vocabulary events are emitted at the level the cheat sheet specifies.
 *
 * @example
 * ```ts
 * import pino from "pino";
 * import { authn_login_fail, createSecurityLogger } from "owasp/vocab";
 *
 * const security = createSecurityLogger(pino(), { appid: "checkout-api" });
 * security.emit(authn_login_fail("joebob1"), { source_ip: "203.0.113.7" }, "Login failed");
 * ```
 */
export function createSecurityLogger(
  target: SecurityLoggerTarget | SecurityLoggerWriter,
  options: SecurityLoggerOptions = {},
): SecurityLogger {
  const critical = options.critical ?? "error";
  const write: SecurityLoggerWriter =
    typeof target === "function"
      ? target
      : (method, record, message) => {
          const methodFn = target[method];
          if (methodFn === undefined) {
            throw new TypeError(`Logger does not implement ${method}()`);
          }
          methodFn.call(target, record, message);
        };

  return {
    emit(event, context = {}, message) {
      const level = levelOf(event);
      if (level === undefined) {
        throw new TypeError(`Unknown security event: ${event.split(":")[0]}`);
      }
      const method = level === "CRITICAL" ? critical : LEVEL_METHOD[level];
      const record: { event: string } & Record<string, unknown> =
        options.appid === undefined
          ? { ...context, event }
          : {
              datetime: formatSecurityDatetime(options.now?.() ?? new Date()),
              appid: options.appid,
              level,
              ...context,
              event,
            };
      write(method, record, message ?? event);
    },
  };
}
