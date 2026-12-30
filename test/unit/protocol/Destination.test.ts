import { describe, test, expect } from "vitest";

import {
  Destination,
  generateLocalDestination,
  LocalDestination,
  SIGNING_PUBLIC_KEY_TYPE,
} from "../../../src/protocol/Destination";
import { randomBytes } from "crypto";
import { verify as verifyED25519, sign as signED25519 } from "@noble/ed25519";
import { RedDSA } from "../../../src/crypto/RedDSA";

describe("Destination", () => {
  test("DSA_SHA1 destinations", () => {
    const { destination } = generateLocalDestination(
      SIGNING_PUBLIC_KEY_TYPE.DSA_SHA1,
    );
    expect(destination.byteLength).toBe(387);
    expect(destination instanceof LocalDestination).toBeTruthy();
    const data = randomBytes(32);
    const sig = destination.sign(data);
    expect(sig.byteLength).toBe(40);
    expect(destination.verify(data, sig)).toBeTruthy();
    expect(destination.hashBuffer.byteLength).toBe(32);
  });

  test("should support ed25519 destinations", () => {
    const { destination, privateSigningKey, publicSigningKey } =
      generateLocalDestination(SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519);
    const data = randomBytes(32);
    expect(destination instanceof LocalDestination).toBeTruthy();
    expect(destination.byteLength).toBe(391);
    const sig = destination.sign(data);
    const sig2 = signED25519(data, privateSigningKey);
    expect(sig).toEqual(Buffer.from(sig2));
    expect(verifyED25519(sig2, data, publicSigningKey)).toBeTruthy();
    expect(sig.byteLength).toBe(64);
    expect(destination.verify(data, sig)).toBeTruthy();
  });

  test("should support RedDSA destinations", () => {
    const { destination, privateSigningKey, publicSigningKey } =
      generateLocalDestination(SIGNING_PUBLIC_KEY_TYPE.RedDSA_SHA512_Ed25519);

    const data = randomBytes(32);
    expect(destination instanceof LocalDestination).toBeTruthy();
    expect(destination.byteLength).toBe(391);

    const sig = destination.sign(data);
    const sig2 = RedDSA.sign(data, Buffer.from(privateSigningKey));

    expect(
      RedDSA.verify(data, sig2, Buffer.from(publicSigningKey)),
    ).toBeTruthy();
    expect(sig.byteLength).toBe(64);
    expect(destination.verify(data, sig)).toBeTruthy();
  });

  test("should support ECDSA_SHA256_P256 destinations", () => {
    const { destination, privateSigningKey, publicSigningKey } =
      generateLocalDestination(SIGNING_PUBLIC_KEY_TYPE.ECDSA_SHA256_P256);
    const data = randomBytes(32);
    expect(destination instanceof LocalDestination).toBeTruthy();
    expect(destination.byteLength).toBe(391);
    const sig = destination.sign(data);
    expect(sig.byteLength).toBe(64);
    expect(destination.verify(data, sig)).toBeTruthy();
  });

  test("should support ECDSA_SHA256_P384 destinations", () => {
    const { destination, privateSigningKey, publicSigningKey } =
      generateLocalDestination(SIGNING_PUBLIC_KEY_TYPE.ECDSA_SHA384_P384);
    const data = randomBytes(32);
    expect(destination instanceof LocalDestination).toBeTruthy();
    expect(destination.byteLength).toBe(391);
    const sig = destination.sign(data);
    expect(sig.byteLength).toBe(96);
    expect(destination.verify(data, sig)).toBeTruthy();
  });

  test("defaults to Ed25519 destinations", () => {
    const { destination } = generateLocalDestination();
    expect(destination.signingPublicKeyType).toBe(
      SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519,
    );
    expect(destination.byteLength).toBe(391);
  });

  test("rejects destinations with unsupported key types or truncated buffers", () => {
    const { destination } = generateLocalDestination(
      SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519,
    );
    expect(() =>
      new Destination(destination.buffer.subarray(0, destination.byteLength - 1)),
    ).toThrow(/too short|unsupported|invalid/i);

    const unknownKeyType = Buffer.from(destination.buffer);
    unknownKeyType.writeUInt16BE(999, 387);
    expect(() => new Destination(unknownKeyType)).toThrow(
      /unsupported|invalid/i,
    );
  });

  test("DSA payload signatures use SHA1withDSA over the raw payload", () => {
    const { destination } = generateLocalDestination(
      SIGNING_PUBLIC_KEY_TYPE.DSA_SHA1,
    );
    const data = Buffer.from("payload signed with DSA");
    const rawSig = destination.sign(data);
    const payloadSig = destination.signPayload(data);
    expect(payloadSig.equals(rawSig)).toBe(true);
    expect(destination.verifyPayload(data, payloadSig)).toBe(true);
    expect(destination.verifyPayload(data, rawSig)).toBe(true);
  });

  test("should support ECDSA_SHA256_P521 destinations", () => {
    const { destination, privateSigningKey, publicSigningKey } =
      generateLocalDestination(SIGNING_PUBLIC_KEY_TYPE.ECDSA_SHA512_P521);
    const data = randomBytes(32);
    expect(destination instanceof LocalDestination).toBeTruthy();
    expect(destination.byteLength).toBe(395);
    const sig = destination.sign(data);
    expect(sig.byteLength).toBe(132);
    expect(destination.verify(data, sig)).toBeTruthy();
  });
});
