/**
 * A vocabulary event string split into its name and percent-decoded parameters.
 */
export type ParsedSecurityEvent = {
  /** The event name before the first `:`, e.g. `authn_login_fail`. */
  name: string;
  /** Parameters after the first `:`, split on `,` and percent-decoded. */
  params: string[];
};

/**
 * Split an OWASP vocabulary event string into its name and parameters.
 *
 * Parameters are percent-decoded once. Ordinary values are unchanged. If a
 * parameter is not valid percent-encoding, it is left as-is.
 *
 * @example
 * ```ts
 * parseEvent("authn_login_fail:joebob1");
 * // { name: "authn_login_fail", params: ["joebob1"] }
 *
 * parseEvent("input_validation_fail:a%2Cb,user1");
 * // { name: "input_validation_fail", params: ["a,b", "user1"] }
 * ```
 */
export function parseEvent(event: string): ParsedSecurityEvent {
  const separator = event.indexOf(":");
  if (separator === -1) {
    return { name: event, params: [] };
  }

  const name = event.slice(0, separator);
  const rest = event.slice(separator + 1);
  if (rest.length === 0) {
    return { name, params: [] };
  }

  return {
    name,
    params: rest.split(",").map(decodeParam),
  };
}

function decodeParam(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
