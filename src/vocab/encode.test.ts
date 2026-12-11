import { describe, expect, it } from "bun:test";

import { encodeList, encodeValue } from "./encode.js";

describe("encodeValue", () => {
  it("leaves ordinary values unchanged", () => {
    expect(encodeValue("joebob1")).toBe("joebob1");
    expect(encodeValue("user@example.com")).toBe("user@example.com");
    expect(encodeValue("203.0.113.7")).toBe("203.0.113.7");
    expect(encodeValue("/users/admin/important")).toBe("/users/admin/important");
    expect(encodeValue("a:b c")).toBe("a:b c");
  });

  it("encodes the delimiter, the escape character and line breaks", () => {
    expect<string>(encodeValue("a,b")).toBe("a%2Cb");
    expect<string>(encodeValue("100%")).toBe("100%25");
    expect<string>(encodeValue("a\nb")).toBe("a%0Ab");
    expect<string>(encodeValue("a\rb")).toBe("a%0Db");
    expect<string>(encodeValue("a\tb")).toBe("a%09b");
    expect<string>(encodeValue("a\0b")).toBe("a%00b");
  });

  it("encodes C1 controls and Unicode line separators", () => {
    expect<string>(encodeValue("\u0085")).toBe("%C2%85");
    expect<string>(encodeValue("\u2028")).toBe("%E2%80%A8");
    expect<string>(encodeValue("\u2029")).toBe("%E2%80%A9");
  });

  it("leaves numbers and bigints unchanged", () => {
    expect(encodeValue(42)).toBe(42);
    expect(encodeValue(42n)).toBe(42n);
  });

  it("round-trips with decodeURIComponent", () => {
    const value = "a,b%\n\u0000\u2028";
    expect(decodeURIComponent(encodeValue(value))).toBe(value);
  });
});

describe("encodeList", () => {
  it("encodes each value before joining", () => {
    expect(encodeList(["read", "write,delete", "admin\n"])).toBe("read,write%2Cdelete,admin%0A");
  });

  it("returns an empty string for an empty list", () => {
    expect(encodeList([])).toBe("");
  });
});
