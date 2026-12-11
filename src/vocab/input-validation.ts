import { encodeValue } from "./encode.js";

/**
 * When input validation fails on the server-side it must either be because
 * a) sufficient validation was not provided on the client, or
 * b) client-side validation was bypassed.
 * In either case it's an opportunity for attack and should be mitigated quickly.
 *
 * **Level:** `WARN`
 *
 * @example
 * ```ts
 * const field = 'date_of_birth';
 * const userId = "joebob1";
 * logger.warn({ event: input_validation_fail(field, userId) }, `User ${userId} submitted data that failed validation.`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.netportal_auth",
 * 	"event": "input_validation_fail:date_of_birth,joebob1",
 * 	"level": "WARN",
 * 	"description": "User joebob1 submitted data that failed validation.",
 * 	"requestId": "e22569d2-5fb6-4453-ae7e-c496a2584d94"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - input_validation_fail](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#input_validation_failfieldonefieldtwouserid)
 */
export function input_validation_fail<F extends string, U extends string | number | bigint>(
  field: F,
  userId: U,
) {
  return `input_validation_fail:${encodeValue(field)},${encodeValue(userId)}` as const;
}

/**
 * When server-side validation of a value against a discrete list of options (e.g. drop down list, radio buttons) fails,
 * it is a strong indication of malicious activity as this indicates the client-side code has been tampered with.
 *
 * **Level:** `CRITICAL`
 *
 * @example
 * ```ts
 * const field = "country";
 * const userId = "joebob1";
 * logger.critical({ event: input_validation_discrete_fail(field, userId) }, `User ${userId} submitted an invalid value for the '${field}' field.`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2021-02-01T08:30:00-0500",
 * 	"appid": "foobar.netportal_auth",
 * 	"event": "input_validation_discrete_fail:country,joebob1",
 * 	"level": "CRITICAL",
 * 	"description": "User joebob1 submitted an invalid value for the 'country' field.",
 * 	"requestId": "6a2d9c1e-7b3f-4d0a-9e8c-2f1b0a3d4c5e"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - input_validation_discrete_fail](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#input_validation_discrete_failfielduserid)
 */
export function input_validation_discrete_fail<
  F extends string,
  U extends string | number | bigint,
>(field: F, userId: U) {
  return `input_validation_discrete_fail:${encodeValue(field)},${encodeValue(userId)}` as const;
}
