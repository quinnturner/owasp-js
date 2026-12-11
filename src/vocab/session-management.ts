import { encodeValue } from "./encode.js";

/**
 * When a new authenticated session is created that session may be logged and activity monitored.
 *
 * **Level:** `INFO`
 *
 * @example
 * ```ts
 * const userId = "joebob1";
 * logger.info({ event: session_created(userId) }, `User ${userId} has started a new session`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.netportal_auth",
 * 	"event": "session_created:joebob1",
 * 	"level": "INFO",
 * 	"description": "User joebob1 has started a new session",
 * 	"requestId": "3852a457-6d69-4f8c-a98e-aeafe5f1fdd1"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - session_created](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#session_createduserid)
 */
export function session_created<U extends string | number | bigint>(userId: U) {
  return `session_created:${encodeValue(userId)}` as const;
}

/**
 * When a user is warned of session to be expired/revoked and chooses to extend their session that activity should be logged.
 * Also, if the system in question contains highly confidential data then extending a session may require additional verification.
 *
 * **Level:** `INFO`
 *
 * @example
 * ```ts
 * const userId = "joebob1";
 * logger.info({ event: session_renewed(userId) }, `User ${userId} was warned of expiring session and extended`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.netportal_auth",
 * 	"event": "session_renewed:joebob1",
 * 	"level": "INFO",
 * 	"description": "User joebob1 was warned of expiring session and extended",
 * 	"requestId": "ec67b394-8391-4579-94fb-a36719ab5292"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - session_renewed](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#session_reneweduserid)
 */
export function session_renewed<U extends string | number | bigint>(userId: U) {
  return `session_renewed:${encodeValue(userId)}` as const;
}

/**
 * When a session expires, especially in the case of an authenticated session or with sensitive data,
 * then that session expiry may be logged and clarifying data included.
 * The reason code may be any such as: logout, timeout, revoked, etc.
 * Sessions should never be deleted but rather expired in the case of revocation requirement.
 *
 * **Level:** `INFO`
 *
 * @example
 * ```ts
 * const userId = "joebob1";
 * const reason = "revoked";
 * logger.info({ event: session_expired(userId, reason) }, `User ${userId} session expired due to administrator ${reason}.`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.netportal_auth",
 * 	"event": "session_expired:joebob1,revoked",
 * 	"level": "INFO",
 * 	"description": "User joebob1 session expired due to administrator revocation.",
 * 	"requestId": "5c0f4762-1170-437f-b618-4406847a533b"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - session_expired](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#session_expireduseridreason)
 */
export function session_expired<U extends string | number | bigint, R extends string>(
  userId: U,
  reason: R,
) {
  return `session_expired:${encodeValue(userId)},${encodeValue(reason)}` as const;
}

/**
 * When a user explicitly logs out (as opposed to a timeout or administrative revocation) the event may be logged.
 * This is a more explicit alternative to `session_expired:[userid,logout]` for systems that distinguish a user-initiated logout.
 * Do not include the raw session ID or bearer token.
 *
 * **Level:** `INFO`
 *
 * @example
 * ```ts
 * const userId = "joebob1";
 * logger.info({ event: session_logout(userId) }, `User ${userId} logged out`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.netportal_auth",
 * 	"event": "session_logout:joebob1",
 * 	"level": "INFO",
 * 	"description": "User joebob1 logged out",
 * 	"requestId": "f2c1a2e4-4f5d-4b6e-8c7d-9a0b1c2d3e4f"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - session_logout](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#session_logoutuserid)
 */
export function session_logout<U extends string | number | bigint>(userId: U) {
  return `session_logout:${encodeValue(userId)}` as const;
}

/**
 * In the case a user attempts to access systems with an expired session, it may be helpful to log,
 * especially if combined with subsequent login failure.
 * This could identify a case where a malicious user is attempting a session hijack or directly accessing another person's machine/browser.
 *
 * **Level:** `CRITICAL`
 *
 * @example
 * ```ts
 * const userId = "joebob1";
 * logger.critical({ event: session_use_after_expire(userId) }, `User ${userId} attempted access after session expired.`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.netportal_auth",
 * 	"event": "session_use_after_expire:joebob1",
 * 	"level": "CRITICAL",
 * 	"description": "User joebob1 attempted access after session expired.",
 * 	"requestId": "..."
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - session_use_after_expire](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#session_use_after_expireuserid)
 */
export function session_use_after_expire<U extends string | number | bigint>(userId: U) {
  return `session_use_after_expire:${encodeValue(userId)}` as const;
}
