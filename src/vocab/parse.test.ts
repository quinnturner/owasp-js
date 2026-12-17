import { describe, expect, it } from "bun:test";

import { authn_login_fail } from "./authentication.js";
import { encodeValue } from "./encode.js";
import { input_validation_fail } from "./input-validation.js";
import { parseEvent } from "./parse.js";

describe("parseEvent", () => {
  it("splits the name and a single parameter", () => {
    expect(parseEvent(authn_login_fail("joebob1"))).toEqual({
      name: "authn_login_fail",
      params: ["joebob1"],
    });
  });

  it("splits multiple parameters", () => {
    expect(parseEvent("authn_login_fail_max:joebob1,5")).toEqual({
      name: "authn_login_fail_max",
      params: ["joebob1", "5"],
    });
  });

  it("percent-decodes parameters once", () => {
    expect(parseEvent(input_validation_fail("a,b", "user1"))).toEqual({
      name: "input_validation_fail",
      params: ["a,b", "user1"],
    });
    expect(parseEvent(`authn_login_fail:${encodeValue("100%")}`)).toEqual({
      name: "authn_login_fail",
      params: ["100%"],
    });
  });

  it("returns an empty params list when there is no colon", () => {
    expect(parseEvent("sys_crash")).toEqual({ name: "sys_crash", params: [] });
  });

  it("returns an empty params list for a trailing colon", () => {
    expect(parseEvent("sys_crash:")).toEqual({ name: "sys_crash", params: [] });
  });

  it("leaves invalid percent-encoding unchanged", () => {
    expect(parseEvent("authn_login_fail:%E0%A4%A")).toEqual({
      name: "authn_login_fail",
      params: ["%E0%A4%A"],
    });
  });
});
