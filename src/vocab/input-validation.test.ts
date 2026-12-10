import { describe, expect, it } from "bun:test";

import { input_validation_discrete_fail, input_validation_fail } from "./input-validation";

describe("input_validation_fail", () => {
  it("should return the correct string", () => {
    const result = input_validation_fail("field1", "user123");
    expect(result).toBe("input_validation_fail:field1,user123");
  });
});

describe("input_validation_discrete_fail", () => {
  it("should return the correct string", () => {
    const result = input_validation_discrete_fail("country", "user123");
    expect(result).toBe("input_validation_discrete_fail:country,user123");
  });

  it("should handle a numeric userId", () => {
    const result = input_validation_discrete_fail("country", 456);
    expect(result).toBe("input_validation_discrete_fail:country,456");
  });

  it("should handle a bigint userId", () => {
    const result = input_validation_discrete_fail("country", BigInt(789));
    expect(result).toBe("input_validation_discrete_fail:country,789");
  });
});
