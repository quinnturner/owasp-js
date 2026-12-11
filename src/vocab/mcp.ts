import { encodeValue } from "./encode.js";

/**
 * When an MCP client or server detects indicators of prompt injection (for example, instructions to ignore
 * system/developer messages, attempts to override tool policies, requests to reveal secrets, or attempts to
 * coerce tool calls outside of the intended task), block or constrain the action and log the event for investigation.
 *
 * > NOTE: Avoid logging the full prompt/tool I/O. Prefer logging a detection category or rule ID, the target
 * > tool/server, and request identifiers to support triage without creating a secondary sensitive-data or
 * > log-injection risk.
 *
 * **Level:** `WARN`
 *
 * @example
 * ```ts
 * const userId = "joebob1";
 * logger.warn({ event: mcp_prompt_injection(userId) }, `A possible prompt injection has occurred`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.cooldevapp_mcp_toolname",
 * 	"event": "mcp_prompt_injection:joebob1",
 * 	"level": "WARN",
 * 	"description": "A possible prompt injection has occurred",
 * 	"requestId": "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - mcp_prompt_injection](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#mcp_prompt_injectionuserid)
 */
export function mcp_prompt_injection<U extends string | number | bigint>(userId: U) {
  return `mcp_prompt_injection:${encodeValue(userId)}` as const;
}

/**
 * When an MCP client or server detects a request pattern intended to exhaust resources (for example, unusually
 * large prompts, repeated retries, tool-call loops, or other behavior that drives excessive token usage and cost),
 * terminate or throttle the activity and log the attempt.
 *
 * > NOTE: Avoid logging full prompts or tool inputs/outputs. Prefer logging measured usage (tokens in/out),
 * > policy thresholds, request identifiers, and the tool/model involved.
 *
 * **Level:** `WARN`
 *
 * @example
 * ```ts
 * const userId = "joebob1";
 * const tokensIn = 18240;
 * const budget = 8000;
 * logger.warn({ event: mcp_resource_exhaustion(userId) }, `Request blocked due to token budget overrun (tokens_in=${tokensIn}, budget=${budget})`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.cooldevapp_mcp_toolname",
 * 	"event": "mcp_resource_exhaustion:joebob1",
 * 	"level": "WARN",
 * 	"description": "Request blocked due to token budget overrun (tokens_in=18240, tokens_out=0, budget=8000)",
 * 	"requestId": "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - mcp_resource_exhaustion](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#mcp_resource_exhaustionuserid)
 */
export function mcp_resource_exhaustion<U extends string | number | bigint>(userId: U) {
  return `mcp_resource_exhaustion:${encodeValue(userId)}` as const;
}

/**
 * When an MCP client or server detects that a tool may be malicious or tampered with (for example, unexpected
 * tool changes, signature/hash verification failures, suspicious tool metadata, or a tool sourced from an
 * agent/tool marketplace with minimal validation), block or quarantine the tool and log the attempt.
 *
 * > NOTE: Tool ecosystems and agent marketplaces can enable rapid proliferation of third-party tools with
 * > relatively low validation. An internal marketplace or hashed allowlist for approved tools is highly recommended.
 *
 * **Level:** `WARN`
 *
 * @example
 * ```ts
 * const userId = "joebob1";
 * const tool = "calendar_sync";
 * logger.warn({ event: mcp_tool_poisoning(userId) }, `Tool execution blocked (tool=${tool}, signature=missing, policy=allowlist_required)`);
 * ```
 * @example
 * ```json
 * {
 * 	"datetime": "2019-01-01 00:00:00,000",
 * 	"appid": "foobar.cooldevapp_mcp_toolname",
 * 	"event": "mcp_tool_poisoning:joebob1",
 * 	"level": "WARN",
 * 	"description": "Tool execution blocked (tool=\"calendar_sync\", source=\"https://marketplace.example/tools/calendar_sync\", version=\"2.4.1\", signature=\"missing\", policy=\"allowlist_required\")",
 * 	"requestId": "3c4d5e6f-7a8b-4c9d-0e1f-2a3b4c5d6e7f"
 * }
 * ```
 * @see [OWASP Logging Vocabulary Cheat Sheet - mcp_tool_poisoning](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html#mcp_tool_poisoninguserid)
 */
export function mcp_tool_poisoning<U extends string | number | bigint>(userId: U) {
  return `mcp_tool_poisoning:${encodeValue(userId)}` as const;
}
