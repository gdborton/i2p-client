import { afterEach, describe, expect, test } from "vitest";
import net from "node:net";
import {
  CreateLeaseSet2Message,
  generateSessionConfigBuffer,
  I2CPSession,
} from "../../../../src/clients/i2cp/i2cp";
import {
  generateLocalDestination,
  SIGNING_PUBLIC_KEY_TYPE,
} from "../../../../src/protocol/Destination";

const createFrame = (type: number, body: Buffer): Buffer => {
  const header = Buffer.alloc(5);
  header.writeUInt32BE(body.byteLength, 0);
  header.writeUInt8(type, 4);
  return Buffer.concat([header, body]);
};

const parseMapping = (
  buffer: Buffer,
  offset: number,
): { entries: Record<string, string>; next: number } => {
  const total = buffer.readUInt16BE(offset);
  let pos = offset + 2;
  const end = pos + total;
  const entries: Record<string, string> = {};
  while (pos < end) {
    const keyLen = buffer.readUInt8(pos);
    pos++;
    const key = buffer.subarray(pos, pos + keyLen).toString("utf8");
    pos += keyLen;
    expect(buffer.readUInt8(pos)).toBe(0x3d);
    pos++;
    const valueLen = buffer.readUInt8(pos);
    pos++;
    const value = buffer.subarray(pos, pos + valueLen).toString("utf8");
    pos += valueLen;
    expect(buffer.readUInt8(pos)).toBe(0x3b);
    pos++;
    entries[key] = value;
  }
  return { entries, next: end };
};

const sleep = (ms: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, ms));

type RecordedFrame = { type: number; body: Buffer };

describe("I2CP session framing and lifecycle", () => {
  let server: net.Server | undefined;
  let session: I2CPSession | undefined;
  let sockets: net.Socket[] = [];

  const startServer = async (
    onFrame: (
      frame: RecordedFrame,
      socket: net.Socket,
    ) => void,
  ) => {
    const frames: RecordedFrame[] = [];
    server = net.createServer((socket) => {
      sockets.push(socket);
      let readBuffer = Buffer.alloc(0);
      let sawProtocolByte = false;
      socket.on("error", () => {});
      socket.on("data", (data) => {
        readBuffer =
          readBuffer.length > 0
            ? Buffer.concat([readBuffer, data])
            : Buffer.from(data);
        if (!sawProtocolByte && readBuffer.length > 0) {
          expect(readBuffer[0]).toBe(0x2a);
          readBuffer = readBuffer.subarray(1);
          sawProtocolByte = true;
        }
        while (readBuffer.length >= 5) {
          const length = readBuffer.readUInt32BE(0);
          const total = 5 + length;
          if (readBuffer.length < total) return;
          const frame = readBuffer.subarray(0, total);
          readBuffer = readBuffer.subarray(total);
          const recorded = {
            type: frame.readUInt8(4),
            body: Buffer.from(frame.subarray(5)),
          };
          frames.push(recorded);
          onFrame(recorded, socket);
        }
      });
    });
    await new Promise<void>((resolve) =>
      server!.listen(0, "127.0.0.1", resolve),
    );
    const address = server.address();
    if (typeof address !== "object" || !address) {
      throw new Error("Failed to get server address");
    }
    return { frames, port: address.port };
  };

  afterEach(async () => {
    if (session) {
      session.close();
      session = undefined;
    }
    for (const socket of sockets) {
      socket.destroy();
    }
    sockets = [];
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = undefined;
    }
  });

  test("sends GetDate authentication credentials", async () => {
    let getDateBody: Buffer | undefined;
    const { port } = await startServer((frame, socket) => {
      if (frame.type === 32) {
        getDateBody = frame.body;
        const timestamp = Buffer.alloc(8);
        timestamp.writeBigUInt64BE(BigInt(Date.now()), 0);
        socket.write(createFrame(33, timestamp));
      }
    });

    session = new I2CPSession({
      i2cpHost: "127.0.0.1",
      i2cpPort: port,
      username: "alice",
      password: "secret",
    });
    await sleep(50);
    expect(getDateBody).toBeDefined();
    const body = getDateBody!;
    expect(body.includes(Buffer.from("i2cp.username"))).toBe(true);
    expect(body.includes(Buffer.from("alice"))).toBe(true);
    expect(body.includes(Buffer.from("i2cp.password"))).toBe(true);
    expect(body.includes(Buffer.from("secret"))).toBe(true);
  });

  test("close() sends DestroySession, rejects pending lookups, and stops reconnecting", async () => {
    let connectionCount = 0;
    let destroyedSessionId: Buffer | undefined;
    let lookupSent = false;
    const { frames, port } = await startServer((frame, socket) => {
      if (frame.type === 32) {
        const timestamp = Buffer.alloc(8);
        timestamp.writeBigUInt64BE(BigInt(Date.now()), 0);
        socket.write(createFrame(33, timestamp));
      } else if (frame.type === 1) {
        socket.write(createFrame(20, Buffer.from([0, 1, 1])));
      } else if (frame.type === 38) {
        lookupSent = true;
      } else if (frame.type === 3) {
        destroyedSessionId = frame.body;
      }
    });
    server!.on("connection", () => {
      connectionCount++;
    });

    session = new I2CPSession({
      i2cpHost: "127.0.0.1",
      i2cpPort: port,
    });
    await new Promise<void>((resolve) =>
      session!.once("session_created", resolve),
    );
    const lookup = session.lookup("pending.i2p");
    while (!lookupSent) {
      await sleep(5);
    }
    session.close();
    await expect(lookup).rejects.toThrow(/closed/i);
    while (!destroyedSessionId) {
      await sleep(5);
    }
    expect(destroyedSessionId).toEqual(Buffer.from([0, 1]));
    expect(frames.some((frame) => frame.type === 3)).toBe(true);
    await sleep(100);
    expect(connectionCount).toBe(1);
    session = undefined;
  });

  test("re-sends GetDate auth credentials after reconnecting", async () => {
    const getDateBodies: Buffer[] = [];
    const { port } = await startServer((frame, socket) => {
      if (frame.type === 32) {
        getDateBodies.push(frame.body);
        const timestamp = Buffer.alloc(8);
        timestamp.writeBigUInt64BE(BigInt(Date.now()), 0);
        socket.write(createFrame(33, timestamp));
      } else if (frame.type === 1) {
        socket.write(createFrame(20, Buffer.from([0, 1, 1])));
      }
    });

    session = new I2CPSession({
      i2cpHost: "127.0.0.1",
      i2cpPort: port,
      username: "alice",
      password: "secret",
      reconnectDelayMs: 10,
    });
    await new Promise<void>((resolve) =>
      session!.once("session_created", resolve),
    );
    expect(getDateBodies).toHaveLength(1);
    sockets[0].destroy();
    while (getDateBodies.length < 2) {
      await sleep(5);
    }
    expect(getDateBodies[1].includes(Buffer.from("i2cp.username"))).toBe(
      true,
    );
    expect(getDateBodies[1].includes(Buffer.from("alice"))).toBe(true);
    expect(getDateBodies[1].includes(Buffer.from("secret"))).toBe(true);
  });

  test("uses ECIES-X25519-only leaseSet encryption configuration", () => {
    const { destination } = generateLocalDestination(
      SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519,
    );
    const config = generateSessionConfigBuffer(destination);
    const { entries } = parseMapping(config, destination.byteLength);
    expect(entries["i2cp.leaseSetEncType"]).toBe("4");
    expect(entries["i2cp.fastReceive"]).toBe("true");
  });

  test("CreateLeaseSet2Message publishes a single X25519 encryption key", () => {
    const { destination } = generateLocalDestination(
      SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519,
    );
    const message = CreateLeaseSet2Message(destination, 1, Buffer.alloc(0));
    expect(message.readUInt8(4)).toBe(41); // CreateLeaseSet2Message
    const body = message.subarray(5);
    expect(body.readUInt16BE(0)).toBe(1);
    expect(body.readUInt8(2)).toBe(3); // LeaseSet2

    let offset = 3 + destination.byteLength + 8;
    const mapping = parseMapping(body, offset);
    expect(mapping.entries).toEqual({});
    offset = mapping.next;

    expect(body.readUInt8(offset)).toBe(1); // one encryption key
    offset++;
    expect(body.readUInt16BE(offset)).toBe(4); // ECIES_X25519
    const publicKeyLength = body.readUInt16BE(offset + 2);
    expect(publicKeyLength).toBe(32);
    offset += 4 + publicKeyLength;
    expect(body.readUInt8(offset)).toBe(0); // zero leases
    offset++;
    offset += destination.signatureByteLength;
    expect(body.readUInt8(offset)).toBe(1); // one private key
    offset++;
    expect(body.readUInt16BE(offset)).toBe(4); // ECIES_X25519
    offset += 2;
    const privateKeyLength = body.readUInt16BE(offset);
    expect(privateKeyLength).toBe(32);
    offset += 2 + privateKeyLength;
    expect(offset).toBe(body.byteLength);
  });
});
