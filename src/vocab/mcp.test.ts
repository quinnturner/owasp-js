import { describe, expect, it } from "bun:test";

import { mcp_prompt_injection, mcp_resource_exhaustion, mcp_tool_poisoning } from "./mcp.js";

describe("mcp_prompt_injection", () => {
  it("should return the correct string when userId is a string", () => {
    const result = mcp_prompt_injection("user123");
    expect(result).toBe("mcp_prompt_injection:user123");
  });

  it("should return the correct string when userId is a number", () => {
    const result = mcp_prompt_injection(123);
    expect(result).toBe("mcp_prompt_injection:123");
  });

  it("should return the correct string when userId is a bigint", () => {
    const result = mcp_prompt_injection(BigInt(123));
    expect(result).toBe("mcp_prompt_injection:123");
  });
});

describe("mcp_resource_exhaustion", () => {
  it("should return the correct string when userId is a string", () => {
    const result = mcp_resource_exhaustion("user123");
    expect(result).toBe("mcp_resource_exhaustion:user123");
  });

  it("should return the correct string when userId is a number", () => {
    const result = mcp_resource_exhaustion(123);
    expect(result).toBe("mcp_resource_exhaustion:123");
  });

  it("should return the correct string when userId is a bigint", () => {
    const result = mcp_resource_exhaustion(BigInt(123));
    expect(result).toBe("mcp_resource_exhaustion:123");
  });
});

describe("mcp_tool_poisoning", () => {
  it("should return the correct string when userId is a string", () => {
    const result = mcp_tool_poisoning("user123");
    expect(result).toBe("mcp_tool_poisoning:user123");
  });

  it("should return the correct string when userId is a number", () => {
    const result = mcp_tool_poisoning(123);
    expect(result).toBe("mcp_tool_poisoning:123");
  });

  it("should return the correct string when userId is a bigint", () => {
    const result = mcp_tool_poisoning(BigInt(123));
    expect(result).toBe("mcp_tool_poisoning:123");
  });
});
