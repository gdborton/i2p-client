import { describe, expect, test } from "vitest";
import { stringToI2CPBuffer } from "../../../../src/clients/i2cp/i2cp";

describe("I2CP string encoding", () => {
  test("encodes values as UTF-8 with byte length prefix", () => {
    const buffer = stringToI2CPBuffer("café");
    expect(buffer[0]).toBe(5);
    expect(buffer.subarray(1).toString("utf8")).toBe("café");
  });

  test("rejects values longer than 255 UTF-8 bytes", () => {
    expect(() => stringToI2CPBuffer("😀".repeat(70))).toThrow(/255 bytes/);
  });
});
