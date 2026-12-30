import { afterEach, describe, expect, it } from "vitest";
import {
  PrimarySession,
  StreamAcceptSocket,
  type RepliableDatagramEvent,
} from "../../../../src/clients/sam/sam";
import { FakeSamServer } from "../../../helpers/fake-sam-server";

const withTimeout = <T>(promise: Promise<T>, timeoutMs = 500): Promise<T> => {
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

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe("SAM client with fake server", () => {
  let server: FakeSamServer | undefined;
  let sessions: PrimarySession[] = [];
  let sockets: StreamAcceptSocket[] = [];

  const startServer = async () => {
    server = await FakeSamServer.start();
    return server;
  };

  const makePrimary = (sam: FakeSamServer) => {
    const primary = new PrimarySession({
      host: sam.host,
      tcpPort: sam.port,
      udpPort: sam.udpPort,
      publicKey: "public",
      privateKey: "private",
    });
    sessions.push(primary);
    return primary;
  };

  afterEach(async () => {
    for (const socket of sockets) {
      try {
        socket.destroy();
      } catch {}
    }
    sockets = [];
    for (const session of sessions) {
      try {
        session.close();
      } catch {}
    }
    sessions = [];
    if (server) {
      await server.close();
      server = undefined;
    }
  });

  describe("handshake and session errors", () => {
    it("rejects when the SAM bridge does not negotiate a version", async () => {
      const sam = await startServer();
      sam.helloResult = "NOVERSION";
      const primary = makePrimary(sam);

      await expect(
        withTimeout(primary.getOrCreateSubsession("app", "STREAM")),
      ).rejects.toThrow(/NOVERSION|handshake|version/i);
    });

    it("rejects when SESSION CREATE fails", async () => {
      const sam = await startServer();
      sam.sessionCreateResult = "DUPLICATED_DEST";
      const primary = makePrimary(sam);

      await expect(
        withTimeout(primary.getOrCreateSubsession("app", "STREAM")),
      ).rejects.toThrow(/DUPLICATED_DEST|SESSION/i);
    });

    it("rejects when SESSION ADD fails", async () => {
      const sam = await startServer();
      sam.sessionAddResult = "I2P_ERROR";
      sam.sessionAddMessage = "cannot add session";
      const primary = makePrimary(sam);
      const expectedIdPrefix = "app-STREAM-";

      await expect(
        withTimeout(primary.getOrCreateSubsession("app", "STREAM")),
      ).rejects.toThrow(/I2P_ERROR|cannot add session/i);
      // Ensure the SESSION ADD actually reached the fake bridge.
      expect(
        sam.commands.some(
          (cmd) =>
            cmd.name === "SESSION ADD" &&
            (cmd.args.ID ?? "").startsWith(expectedIdPrefix),
        ),
      ).toBe(true);
    });

    it("uses STYLE=MASTER for maximum router compatibility", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);

      await withTimeout(primary.getOrCreateSubsession("app", "STREAM"));

      const createCommand = sam.commands.find(
        (cmd) => cmd.name === "SESSION CREATE",
      );
      expect(createCommand?.args.STYLE).toBe("MASTER");
    });
  });

  describe("stream connection framing", () => {
    it("preserves payload sent in the same chunk as STREAM STATUS OK", async () => {
      const sam = await startServer();
      sam.onStreamConnect = (connection, _command, s) => {
        s.completeStreamConnect(
          connection,
          Buffer.from("STREAM STATUS RESULT=OK\nhello"),
        );
      };
      const primary = makePrimary(sam);
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );

      const stream = await withTimeout(
        streamSession.createStream({
          destination: "DEST",
          fromPort: 0,
          toPort: 0,
        }),
      );
      const data = await withTimeout(
        new Promise<Buffer>((resolve) => {
          stream.on("data", (chunk: Buffer) => resolve(chunk));
        }),
      );
      expect(data.toString()).toBe("hello");
    });

    it("handles a STREAM ACCEPT destination line and payload in one chunk", async () => {
      const sam = await startServer();
      const accept = new StreamAcceptSocket({
        host: sam.host,
        port: sam.port,
        sessionId: "accept-1",
        fromPort: 0,
      });
      sockets.push(accept);
      const pending = await sam.waitForPendingAccept("accept-1");

      let received = Buffer.alloc(0);
      const dataPromise = new Promise<Buffer>((resolve) => {
        accept.on("data", (chunk: Buffer) => {
          received = Buffer.concat([received, chunk]);
          resolve(received);
        });
      });
      const streamPromise = new Promise<void>((resolve) => {
        accept.once("stream", () => resolve());
      });

      sam.writeToConnection(
        pending.connection,
        "DEST FROM_PORT=0 TO_PORT=0\nhello",
      );

      await withTimeout(streamPromise);
      expect(accept.getDestination()).toBe("DEST");
      expect((await withTimeout(dataPromise)).toString()).toBe("hello");
    });

    it("handles a STREAM ACCEPT destination line split across chunks", async () => {
      const sam = await startServer();
      const accept = new StreamAcceptSocket({
        host: sam.host,
        port: sam.port,
        sessionId: "accept-split",
        fromPort: 0,
      });
      sockets.push(accept);
      const pending = await sam.waitForPendingAccept("accept-split");

      let received = Buffer.alloc(0);
      const dataPromise = new Promise<Buffer>((resolve) => {
        accept.on("data", (chunk: Buffer) => {
          received = Buffer.concat([received, chunk]);
          if (received.toString().includes("hello")) resolve(received);
        });
      });
      const streamPromise = new Promise<void>((resolve) => {
        accept.once("stream", () => resolve());
      });

      sam.writeToConnection(pending.connection, "DEST FROM_PORT=0 ");
      await sleep(20);
      sam.writeToConnection(pending.connection, "TO_PORT=0\nhello");

      await withTimeout(streamPromise);
      expect(accept.getDestination()).toBe("DEST");
      expect((await withTimeout(dataPromise)).toString()).toBe("hello");
    });

    it("StreamSession emits the real destination and first payload", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );
      const pending = await sam.waitForPendingAccept();

      let received = Buffer.alloc(0);
      let acceptedSocket: StreamAcceptSocket | undefined;
      const dataPromise = new Promise<Buffer>((resolve) => {
        streamSession.once("stream", (socket) => {
          acceptedSocket = socket;
          socket.on("data", (chunk: Buffer) => {
            received = Buffer.concat([received, chunk]);
            resolve(received);
          });
        });
      });

      sam.writeToConnection(
        pending.connection,
        "DEST FROM_PORT=0 TO_PORT=0\nhello",
      );

      const result = await withTimeout(dataPromise);
      expect(result.toString()).toBe("hello");
      expect(acceptedSocket?.getDestination()).toBe("DEST");
    });
  });

  describe("datagram parsing", () => {
    it("delivers repliable datagrams on wildcard sessions", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const datagramSession = await withTimeout(
        primary.getOrCreateSubsession("app", "DATAGRAM"),
      );
      const addCommand = await sam.waitForCommand(
        (cmd) =>
          cmd.name === "SESSION ADD" && cmd.args.STYLE === "DATAGRAM",
      );
      const sessionId = addCommand.args.ID;
      const messagePromise = withTimeout(
        new Promise<RepliableDatagramEvent>((resolve) => {
          datagramSession.once("repliableDatagram", resolve);
        }),
      );

      await sam.sendToForwardPort(
        sessionId,
        "DEST FROM_PORT=5 TO_PORT=14\nhello",
      );
      const message = await messagePromise;
      expect(message.destination).toBe("DEST");
      expect(message.fromPort).toBe(5);
      expect(message.toPort).toBe(14);
      expect(message.payload.toString()).toBe("hello");
    });

    it("parses i2pd-style repliable datagrams without port fields", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const datagramSession = await withTimeout(
        primary.getOrCreateSubsession("app", "DATAGRAM", 13),
      );
      const addCommand = await sam.waitForCommand(
        (cmd) =>
          cmd.name === "SESSION ADD" && cmd.args.STYLE === "DATAGRAM",
      );
      const sessionId = addCommand.args.ID;
      const messagePromise = withTimeout(
        new Promise<RepliableDatagramEvent>((resolve) => {
          datagramSession.once("repliableDatagram", resolve);
        }),
      );

      await sam.sendToForwardPort(sessionId, "DEST\nhello");
      const message = await messagePromise;
      expect(message.destination).toBe("DEST");
      expect(message.payload.toString()).toBe("hello");
      expect(message.toPort).toBe(13);
    });

    it("does not treat raw payload text as a repliable datagram header", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const rawSession = await withTimeout(
        primary.getOrCreateSubsession("app", "RAW"),
      );
      const addCommand = await sam.waitForCommand(
        (cmd) => cmd.name === "SESSION ADD" && cmd.args.STYLE === "RAW",
      );
      const sessionId = addCommand.args.ID;
      const payload = Buffer.from("FROM_PORT=not-a-header");
      const rawPromise = withTimeout(
        new Promise<Buffer>((resolve) => {
          rawSession.once("rawDatagram", resolve);
        }),
      );

      await sam.sendToForwardPort(sessionId, payload);
      expect((await rawPromise).equals(payload)).toBe(true);
    });
  });
});
