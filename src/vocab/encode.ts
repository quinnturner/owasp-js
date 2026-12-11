import type { Join } from "./join.js";

/**
 * Characters that can break the `event:param1,param2` format or inject a line into a log stream:
 * the `%` escape character, the `,` parameter delimiter, ASCII/C1 control characters, and the
 * Unicode line/paragraph separators.
 */
// eslint-disable-next-line no-control-regex -- control characters are exactly what must be escaped
const UNSAFE = /[%,\u0000-\u001F\u007F-\u009F\u2028\u2029]/g;

/**
 * Encode a value so it cannot break the event format or inject log lines.
 *
 * Unsafe characters are UTF-8 percent-encoded, using the same convention as `encodeURIComponent`.
 * Ordinary values (user IDs, emails, IPs, file paths without commas) are unchanged.
 * Decode with `decodeURIComponent`.
 *
 * @example
 * ```ts
 * encodeValue("a,b\nc"); // "a%2Cb%0Ac"
 * ```
 */
export function encodeValue<T extends string | number | bigint>(value: T): T {
  if (typeof value !== "string") {
    return value;
  }
  // shortcut: the return type describes the raw value, not the encoded string. Encoding only
  // changes values that contain unsafe characters, which are logged, not compared.
  return value.replace(UNSAFE, (char) => encodeURIComponent(char)) as T;
}

/**
 * Encode each value and join them with the event parameter delimiter.
 */
export function encodeList<T extends readonly (string | number | bigint)[]>(
  values: T,
): Join<T, ","> {
  return values.map((value) => encodeValue(value)).join(",") as Join<T, ",">;
}
