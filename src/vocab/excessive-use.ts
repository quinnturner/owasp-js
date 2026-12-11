import { encodeValue } from "./encode.js";

/**
 * Expected service limit ceilings should be established and alerted when exceeded, even if simply for managing costs and scaling.
 *
 * **Level:** `WARN`
 *
 * @example
 * ```ts
 * const user = "joebob1";
 * const max = 100000;
 * logger.warn({ event: excess_rate_limit_exceeded(user, max) }, `User ${user} has exceeded max:${max} requests`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.netportal_auth",
 * 	"event": "excess_rate_limit_exceeded:app.foobarapi.prod,100000",
 * 	"level": "WARN",
 * 	"description": "User app.foobarapi.prod has exceeded max:100000 requests",
 * 	"requestId": "e997c333-fd0a-4880-b6d0-27e871285e50"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - excess_rate_limit_exceeded](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#excess_rate_limit_exceededuseridmax)
 */
export function excess_rate_limit_exceeded<
  U extends string | number | bigint,
  M extends string | number | bigint,
>(userId: U, max: M) {
  return `excess_rate_limit_exceeded:${encodeValue(userId)},${encodeValue(max)}` as const;
}

/**
 * When a user exceeds the maximum number of concurrent sessions allowed it should be logged.
 * An unusually high concurrent-session count can indicate credential sharing or account takeover.
 *
 * **Level:** `WARN`
 *
 * @example
 * ```ts
 * const userId = "joebob1";
 * const max = 5;
 * logger.warn({ event: excess_sessions_exceeded(userId, max) }, `User ${userId} exceeded the max of ${max} concurrent sessions`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.netportal_auth",
 * 	"event": "excess_sessions_exceeded:app.foobarapi.prod,5",
 * 	"level": "WARN",
 * 	"description": "User app.foobarapi.prod exceeded the max of 5 concurrent sessions",
 * 	"requestId": "0b7e2f4a-6c1d-4e8b-9a3f-5d2c1b0a9e8f"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - excess_sessions_exceeded](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#excess_sessions_exceededuseridmax)
 */
export function excess_sessions_exceeded<
  U extends string | number | bigint,
  M extends string | number | bigint,
>(userId: U, max: M) {
  return `excess_sessions_exceeded:${encodeValue(userId)},${encodeValue(max)}` as const;
}
