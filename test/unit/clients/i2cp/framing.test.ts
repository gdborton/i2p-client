import { afterEach, describe, expect, test } from "vitest";
import net from "node:net";
import { I2CPSession } from "../../../../src/clients/i2cp/i2cp";

const createI2cpFrame = (type: number, body: Buffer): Buffer => {
  const header = Buffer.alloc(5);
  header.writeUInt32BE(body.byteLength, 0);
  header.writeUInt8(type, 4);
  return Buffer.concat([header, body]);
};

const withTimeout = <T>(promise: Promise<T>, timeoutMs = 1000): Promise<T> => {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error("Timed out waiting for promise")),
      timeoutMs,
    );
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
};

describe("I2CP TCP framing", () => {
  let server: net.Server | undefined;
  let session: I2CPSession | undefined;

  afterEach(async () => {
    if (session) {
      const raw = session as unknown as {
        socket: net.Socket;
      };
      raw.socket.removeAllListeners("close");
      raw.socket.removeAllListeners("error");
      raw.socket.destroy();
      session = undefined;
    }
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = undefined;
    }
  });

  test("reassembles a SessionStatus split across TCP chunks", async () => {
    server = net.createServer((socket) => {
      const timestamp = Buffer.alloc(8);
      timestamp.writeBigUInt64BE(BigInt(Date.now()), 0);
      const setDate = createI2cpFrame(33, timestamp);
      const sessionStatus = createI2cpFrame(20, Buffer.from([0, 1, 1]));
      socket.once("data", () => {
        // Send SetDate, then split SessionStatus across chunks.
        socket.write(setDate);
        socket.write(sessionStatus.subarray(0, 6));
        setTimeout(() => socket.write(sessionStatus.subarray(6)), 10);
      });
    });
    await new Promise<void>((resolve) =>
      server!.listen(0, "127.0.0.1", resolve),
    );
    const address = server.address();
    if (typeof address !== "object" || !address) {
      throw new Error("Failed to get server address");
    }

    session = new I2CPSession({
      i2cpHost: "127.0.0.1",
      i2cpPort: address.port,
    });
    await withTimeout(
      new Promise<void>((resolve) => {
        session!.once("session_created", resolve);
      }),
    );
  });
});
