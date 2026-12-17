import { describe, expect, it } from "bun:test";

import { authn_login_fail } from "./authentication.js";
import { authz_fail } from "./authorization.js";
import { upload_validation } from "./file-upload.js";
import { createSecurityRecord, formatSecurityDatetime, toOtelLogRecord } from "./record.js";

describe("formatSecurityDatetime", () => {
  it("formats a Date as ISO 8601 UTC", () => {
    expect(formatSecurityDatetime(new Date("2026-12-11T16:00:00.000Z"))).toBe(
      "2026-12-11T16:00:00.000Z",
    );
  });

  it("passes through an ISO string", () => {
    expect(formatSecurityDatetime("2021-01-01T01:01:01-0700")).toBe("2021-01-01T01:01:01-0700");
  });
});

describe("createSecurityRecord", () => {
  it("builds the required cheat sheet fields", () => {
    const record = createSecurityRecord({
      appid: "checkout-api",
      event: authn_login_fail("joebob1"),
      datetime: "2026-12-11T16:00:00.000Z",
    });
    expect(record).toEqual({
      datetime: "2026-12-11T16:00:00.000Z",
      appid: "checkout-api",
      event: "authn_login_fail:joebob1",
      level: "WARN",
    });
  });

  it("includes optional fields when set and omits the rest", () => {
    const record = createSecurityRecord({
      appid: "checkout-api",
      event: authn_login_fail("joebob1"),
      datetime: new Date("2026-12-11T16:00:00.000Z"),
      description: "Login failed",
      source_ip: "203.0.113.7",
      request_method: "POST",
      port: 443,
    });
    expect(record).toEqual({
      datetime: "2026-12-11T16:00:00.000Z",
      appid: "checkout-api",
      event: "authn_login_fail:joebob1",
      level: "WARN",
      description: "Login failed",
      source_ip: "203.0.113.7",
      request_method: "POST",
      port: 443,
    });
    expect("useragent" in record).toBe(false);
  });

  it("resolves the conditional upload_validation level", () => {
    expect(
      createSecurityRecord({
        appid: "uploads",
        event: upload_validation("file.png", "clamav", "FAILED"),
        datetime: "2026-12-11T16:00:00.000Z",
      }).level,
    ).toBe("CRITICAL");
  });

  it("throws on an unknown event", () => {
    expect(() => createSecurityRecord({ appid: "app", event: "custom_event:value" })).toThrow(
      "Unknown security event: custom_event",
    );
  });
});

describe("toOtelLogRecord", () => {
  it("flattens cheat sheet fields into scalar owasp.* attributes", () => {
    const record = createSecurityRecord({
      appid: "checkout-api",
      event: authn_login_fail("joebob1"),
      datetime: "2026-12-11T16:00:00.000Z",
      description: "Login failed",
      source_ip: "203.0.113.7",
    });
    expect(toOtelLogRecord(record, "Login failed")).toEqual({
      body: "Login failed",
      severityText: "WARN",
      severityNumber: 13,
      attributes: {
        "owasp.datetime": "2026-12-11T16:00:00.000Z",
        "owasp.appid": "checkout-api",
        "owasp.event": "authn_login_fail:joebob1",
        "owasp.level": "WARN",
        "owasp.event.name": "authn_login_fail",
        "owasp.event.params": "joebob1",
        "owasp.description": "Login failed",
        "owasp.source_ip": "203.0.113.7",
      },
    });
  });

  it("maps CRITICAL to OTel ERROR while keeping owasp.level", () => {
    const record = createSecurityRecord({
      appid: "checkout-api",
      event: authz_fail("joebob1", "/admin"),
      datetime: "2026-12-11T16:00:00.000Z",
    });
    const otel = toOtelLogRecord(record);
    expect(otel.severityText).toBe("ERROR");
    expect(otel.severityNumber).toBe(17);
    expect(otel.attributes["owasp.level"]).toBe("CRITICAL");
    expect(otel.body).toBe(record.event);
    expect(otel.attributes["owasp.event.params"]).toBe("joebob1,/admin");
  });

  it("falls back from message to description to event", () => {
    const base = {
      appid: "checkout-api",
      event: authn_login_fail("joebob1"),
      datetime: "2026-12-11T16:00:00.000Z",
    } as const;
    expect(toOtelLogRecord(createSecurityRecord(base)).body).toBe("authn_login_fail:joebob1");
    expect(
      toOtelLogRecord(createSecurityRecord({ ...base, description: "from record" })).body,
    ).toBe("from record");
    expect(
      toOtelLogRecord(createSecurityRecord({ ...base, description: "from record" }), "from message")
        .body,
    ).toBe("from message");
  });
});
