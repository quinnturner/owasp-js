import { describe, expect, it } from "bun:test";

import {
  authn_login_fail,
  authn_login_success,
  authn_password_change_fail,
} from "./authentication.js";
import { upload_validation } from "./file-upload.js";
import { createSecurityLogger } from "./log.js";

type Call = { method: string; record: Record<string, unknown>; message?: string };

class FakeLogger {
  calls: Call[] = [];

  info(record: Record<string, unknown>, message?: string) {
    this.calls.push({ method: "info", record, message });
  }
  warn(record: Record<string, unknown>, message?: string) {
    this.calls.push({ method: "warn", record, message });
  }
  error(record: Record<string, unknown>, message?: string) {
    this.calls.push({ method: "error", record, message });
  }
  fatal(record: Record<string, unknown>, message?: string) {
    this.calls.push({ method: "fatal", record, message });
  }
}

describe("createSecurityLogger", () => {
  it("emits INFO events at info", () => {
    const logger = new FakeLogger();
    const security = createSecurityLogger(logger);
    security.emit(authn_login_success("joebob1"), { requestId: "req-1" }, "Login succeeded");
    expect(logger.calls).toEqual([
      {
        method: "info",
        record: { requestId: "req-1", event: "authn_login_success:joebob1" },
        message: "Login succeeded",
      },
    ]);
  });

  it("emits WARN events at warn", () => {
    const logger = new FakeLogger();
    const security = createSecurityLogger(logger);
    security.emit(authn_login_fail("joebob1"));
    expect(logger.calls[0]?.method).toBe("warn");
    expect(logger.calls[0]?.message).toBe("authn_login_fail:joebob1");
  });

  it("emits CRITICAL events at error by default", () => {
    const logger = new FakeLogger();
    const security = createSecurityLogger(logger);
    security.emit(authn_password_change_fail("joebob1"));
    expect(logger.calls[0]?.method).toBe("error");
  });

  it("can emit CRITICAL events at fatal", () => {
    const logger = new FakeLogger();
    const security = createSecurityLogger(logger, { critical: "fatal" });
    security.emit(authn_password_change_fail("joebob1"));
    expect(logger.calls[0]?.method).toBe("fatal");
  });

  it("resolves the conditional upload_validation level", () => {
    const logger = new FakeLogger();
    const security = createSecurityLogger(logger);
    security.emit(upload_validation("file.png", "clamav", "FAILED"));
    expect(logger.calls[0]?.method).toBe("error");
  });

  it("throws when the logger has no method for the level", () => {
    const security = createSecurityLogger({});
    expect(() => security.emit(authn_login_fail("joebob1"))).toThrow(
      "Logger does not implement warn()",
    );
  });

  it("accepts a custom writer", () => {
    const calls: unknown[] = [];
    const security = createSecurityLogger((method, record, message) => {
      calls.push([method, record, message]);
    });
    security.emit(authn_login_fail("joebob1"), { requestId: "req-1" }, "Login failed");
    expect(calls).toEqual([
      ["warn", { requestId: "req-1", event: "authn_login_fail:joebob1" }, "Login failed"],
    ]);
  });

  it("throws on an unknown event", () => {
    const logger = new FakeLogger();
    const security = createSecurityLogger(logger);
    expect(() => security.emit("custom_event:value")).toThrow(
      "Unknown security event: custom_event",
    );
  });

  it("enriches records with datetime, appid, and level when appid is set", () => {
    const logger = new FakeLogger();
    const security = createSecurityLogger(logger, {
      appid: "checkout-api",
      now: () => new Date("2026-12-11T16:00:00.000Z"),
    });
    security.emit(
      authn_login_fail("joebob1"),
      { source_ip: "203.0.113.7", requestId: "req-1" },
      "Login failed",
    );
    expect(logger.calls).toEqual([
      {
        method: "warn",
        record: {
          datetime: "2026-12-11T16:00:00.000Z",
          appid: "checkout-api",
          level: "WARN",
          source_ip: "203.0.113.7",
          requestId: "req-1",
          event: "authn_login_fail:joebob1",
        },
        message: "Login failed",
      },
    ]);
  });
});
