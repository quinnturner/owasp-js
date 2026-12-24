export type SecurityLevel = "INFO" | "WARN" | "CRITICAL";

type LevelRule = SecurityLevel | ((event: string) => SecurityLevel);

/**
 * The level from the OWASP Logging Vocabulary Cheat Sheet for each event.
 *
 * Most events have a single level. `upload_validation` is INFO for PASSED/INCOMPLETE and
 * CRITICAL for FAILED, so it is resolved from the event string.
 */
export const EVENT_LEVELS = {
  // Authentication
  authn_login_success: "INFO",
  authn_login_successafterfail: "INFO",
  authn_login_fail: "WARN",
  authn_login_fail_max: "WARN",
  authn_login_lock: "WARN",
  authn_password_change: "INFO",
  authn_password_change_fail: "CRITICAL",
  authn_impossible_travel: "CRITICAL",
  authn_token_created: "INFO",
  authn_token_revoked: "INFO",
  authn_token_reuse: "CRITICAL",
  authn_token_delete: "WARN",

  // Authorization
  authz_fail: "CRITICAL",
  authz_change: "WARN",
  authz_admin: "WARN",

  // Cryptography
  crypt_decrypt_fail: "WARN",
  crypt_encrypt_fail: "WARN",

  // Excessive use
  excess_rate_limit_exceeded: "WARN",
  excess_sessions_exceeded: "WARN",

  // File upload
  upload_complete: "INFO",
  upload_stored: "INFO",
  upload_validation: (event) => (event.endsWith(",FAILED") ? "CRITICAL" : "INFO"),
  upload_delete: "INFO",

  // Input validation
  input_validation_fail: "WARN",
  input_validation_discrete_fail: "CRITICAL",

  // Malicious behavior
  malicious_excess_404: "WARN",
  malicious_extraneous: "CRITICAL",
  malicious_attack_tool: "CRITICAL",
  malicious_cors: "CRITICAL",
  malicious_direct_reference: "CRITICAL",
  malicious_sqli: "CRITICAL",
  malicious_csrf: "WARN",
  malicious_csp_violation: "WARN",

  // MCP
  mcp_prompt_injection: "WARN",
  mcp_resource_exhaustion: "WARN",
  mcp_tool_poisoning: "WARN",

  // Privilege changes
  privilege_permissions_changed: "WARN",

  // Sensitive data changes
  sensitive_create: "WARN",
  sensitive_read: "WARN",
  sensitive_update: "WARN",
  sensitive_delete: "WARN",

  // Sequence errors
  sequence_fail: "CRITICAL",

  // Session management
  session_created: "INFO",
  session_renewed: "INFO",
  session_expired: "INFO",
  session_logout: "INFO",
  session_use_after_expire: "CRITICAL",

  // System events
  sys_startup: "WARN",
  sys_shutdown: "WARN",
  sys_restart: "WARN",
  sys_crash: "WARN",
  sys_monitor_disabled: "WARN",
  sys_monitor_enabled: "WARN",

  // User management
  user_created: "WARN",
  user_updated: "WARN",
  user_archived: "WARN",
  user_deleted: "WARN",
} as const satisfies Record<string, LevelRule>;

export type SecurityEventName = keyof typeof EVENT_LEVELS;

/**
 * Look up the cheat sheet level for an event string. Returns `undefined` for unknown events.
 */
export function levelOf(event: string): SecurityLevel | undefined {
  const separator = event.indexOf(":");
  const name = separator === -1 ? event : event.slice(0, separator);
  if (!Object.hasOwn(EVENT_LEVELS, name)) {
    return undefined;
  }
  const rule = (EVENT_LEVELS as Record<string, LevelRule>)[name];
  return typeof rule === "function" ? rule(event) : rule;
}
