import { describe, expect, it } from "bun:test";

import { crypt_decrypt_fail, crypt_encrypt_fail } from "./crypt.js";

describe("crypt_decrypt_fail", () => {
  it("should return the correct string when userId is a string", () => {
    const result = crypt_decrypt_fail("user123");
    expect(result).toBe("crypt_decrypt_fail:user123");
  });

  it("should return the correct string when userId is a number", () => {
    const result = crypt_decrypt_fail(123);
    expect(result).toBe("crypt_decrypt_fail:123");
  });

  it("should return the correct string when userId is a bigint", () => {
    const result = crypt_decrypt_fail(BigInt(123));
    expect(result).toBe("crypt_decrypt_fail:123");
  });
});

describe("crypt_encrypt_fail", () => {
  it("should return the correct string when userId is a string", () => {
    const result = crypt_encrypt_fail("user123");
    expect(result).toBe("crypt_encrypt_fail:user123");
  });

  it("should return the correct string when userId is a number", () => {
    const result = crypt_encrypt_fail(123);
    expect(result).toBe("crypt_encrypt_fail:123");
  });

  it("should return the correct string when userId is a bigint", () => {
    const result = crypt_encrypt_fail(BigInt(123));
    expect(result).toBe("crypt_encrypt_fail:123");
  });
});
