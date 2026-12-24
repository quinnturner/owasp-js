import { describe, expect, it } from "bun:test";

import * as vocab from "./index.js";
import { EVENT_LEVELS, levelOf } from "./levels.js";

const helpers = new Set([
  "EVENT_LEVELS",
  "levelOf",
  "encodeValue",
  "encodeList",
  "createSecurityLogger",
]);

describe("EVENT_LEVELS", () => {
  it("has an entry for every exported event", () => {
    const eventNames = Object.keys(vocab).filter((name) => !helpers.has(name));
    expect(eventNames.length).toBeGreaterThan(0);
    for (const name of eventNames) {
      expect(EVENT_LEVELS).toHaveProperty(name);
    }
  });

  it("has a function export for every entry", () => {
    for (const name of Object.keys(EVENT_LEVELS)) {
      expect(typeof (vocab as Record<string, unknown>)[name]).toBe("function");
    }
  });

  it("contains only known levels or resolver functions", () => {
    for (const rule of Object.values(EVENT_LEVELS)) {
      if (typeof rule === "string") {
        expect(["INFO", "WARN", "CRITICAL"]).toContain(rule);
      } else {
        expect(typeof rule).toBe("function");
      }
    }
  });
});

describe("levelOf", () => {
  it("looks up a level from an event string", () => {
    expect(levelOf("authn_login_fail:joebob1")).toBe("WARN");
    expect(levelOf("authn_password_change_fail:joebob1")).toBe("CRITICAL");
    expect(levelOf("session_created:joebob1")).toBe("INFO");
  });

  it("accepts an event name without parameters", () => {
    expect(levelOf("sys_crash")).toBe("WARN");
  });

  it("returns undefined for an unknown event", () => {
    expect(levelOf("not_a_real_event:value")).toBeUndefined();
  });

  it("returns undefined for Object.prototype property names", () => {
    expect(levelOf("toString")).toBeUndefined();
    expect(levelOf("constructor")).toBeUndefined();
    expect(levelOf("valueOf")).toBeUndefined();
    expect(levelOf("hasOwnProperty")).toBeUndefined();
    expect(levelOf("__proto__:value")).toBeUndefined();
  });

  it("resolves the conditional level for upload_validation", () => {
    expect(levelOf("upload_validation:file.png,clamav,PASSED")).toBe("INFO");
    expect(levelOf("upload_validation:file.png,clamav,INCOMPLETE")).toBe("INFO");
    expect(levelOf("upload_validation:file.png,clamav,FAILED")).toBe("CRITICAL");
  });
});
