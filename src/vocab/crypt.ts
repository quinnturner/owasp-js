import { encodeValue } from "./encode.js";

/**
 * Failure to perform decryption could be simply due to a system error, or it may be related to authorization
 * failures where a user lacks permissions on the related data.
 *
 * **Level:** `WARN`
 *
 * @example
 * ```ts
 * const userId = "joebob1";
 * logger.warn({ event: crypt_decrypt_fail(userId) }, `User ${userId} was unable to perform decryption`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.netportal_auth",
 * 	"event": "crypt_decrypt_fail:joebob1",
 * 	"level": "WARN",
 * 	"description": "User joebob1 was unable to perform decryption",
 * 	"requestId": "7c3e1a9d-2f4b-4a6c-8d0e-1b2a3c4d5e6f"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - crypt_decrypt_fail](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#crypt_decrypt_failuserid)
 */
export function crypt_decrypt_fail<U extends string | number | bigint>(userId: U) {
  return `crypt_decrypt_fail:${encodeValue(userId)}` as const;
}

/**
 * Failure to perform encryption could be simply due to a system error, or it may be related to authorization
 * failures where a user lacks permissions on the related data.
 *
 * **Level:** `WARN`
 *
 * @example
 * ```ts
 * const userId = "joebob1";
 * logger.warn({ event: crypt_encrypt_fail(userId) }, `User ${userId} was unable to perform encryption`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.netportal_auth",
 * 	"event": "crypt_encrypt_fail:joebob1",
 * 	"level": "WARN",
 * 	"description": "User joebob1 was unable to perform encryption",
 * 	"requestId": "8d4f2b0e-3a5c-4b7d-9e1f-2c3b4d5e6f70"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - crypt_encrypt_fail](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#crypt_encrypt_failuserid)
 */
export function crypt_encrypt_fail<U extends string | number | bigint>(userId: U) {
  return `crypt_encrypt_fail:${encodeValue(userId)}` as const;
}
