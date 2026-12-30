import { afterEach, describe, expect, it } from "vitest";
import { Readable } from "node:stream";
import {
  extractSigningPrivateKey,
  generateDestination,
  PrimarySession,
  StreamAcceptSocket,
  StreamSocket,
  type RepliableDatagramEvent,
} from "../../../../src/clients/sam/sam";
import {
  generateLocalDestination,
  SIGNING_PUBLIC_KEY_TYPE,
} from "../../../../src/protocol/Destination";
import { bufferDestinationToString } from "../../../../src/utils/utils";
import { FakeSamServer } from "../../../helpers/fake-sam-server";
import { TEST_CERT, TEST_KEY } from "../../../helpers/test-cert";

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
  let servers: FakeSamServer[] = [];
  let sessions: PrimarySession[] = [];
  let sockets: StreamAcceptSocket[] = [];

  const startServer = async () => {
    const server = await FakeSamServer.start();
    servers.push(server);
    return server;
  };

  const makePrimary = (sam: FakeSamServer) => {
    const primary = new PrimarySession({
      host: sam.host,
      tcpPort: sam.port,
      udpPort: sam.udpPort,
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
    for (const fakeServer of servers) {
      await fakeServer.close();
    }
    servers = [];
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

    it("allows retrying SESSION CREATE after a failure", async () => {
      const sam = await startServer();
      sam.sessionCreateResult = "I2P_ERROR";
      sam.sessionCreateMessage = "temporary";
      const primary = makePrimary(sam);

      await expect(
        withTimeout(primary.getOrCreateSubsession("app", "STREAM")),
      ).rejects.toThrow(/I2P_ERROR|temporary/i);

      sam.sessionCreateResult = "OK";
      sam.sessionCreateMessage = undefined;
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );
      expect(streamSession).toBeDefined();
      const createCommands = sam.commands.filter(
        (cmd) => cmd.name === "SESSION CREATE",
      );
      expect(createCommands).toHaveLength(2);
    });

    it("times out SESSION CREATE instead of hanging forever", async () => {
      const sam = await startServer();
      sam.onSessionCreate = () => false;
      const primary = new PrimarySession({
        host: sam.host,
        tcpPort: sam.port,
        udpPort: sam.udpPort,
        privateKey: "private",
        timeoutMs: 50,
      });
      sessions.push(primary);

      await expect(
        withTimeout(primary.getOrCreateSubsession("app", "STREAM"), 400),
      ).rejects.toThrow(/SESSION CREATE timed out/i);
    });

    it("rejects SESSION CREATE when the control socket closes", async () => {
      const sam = await startServer();
      sam.onSessionCreate = (_command, connection) => {
        connection.socket.end();
        return false;
      };
      const primary = makePrimary(sam);

      await expect(
        withTimeout(primary.getOrCreateSubsession("app", "STREAM"), 400),
      ).rejects.toThrow(/closed/i);
    });

    it("sends escaped USER/PASSWORD credentials in HELLO", async () => {
      const sam = await startServer();
      const primary = new PrimarySession({
        host: sam.host,
        tcpPort: sam.port,
        udpPort: sam.udpPort,
        privateKey: "private",
        user: 'u"ser',
        password: "p\\ass",
      });
      sessions.push(primary);
      await withTimeout(primary.getOrCreateSubsession("app", "STREAM"));
      const hello = await sam.waitForCommand(
        (cmd) => cmd.name === "HELLO VERSION",
      );
      expect(hello.line).toContain(
        'USER="u\\"ser" PASSWORD="p\\\\ass"',
      );
    });

    it("requires USER and PASSWORD together", async () => {
      const sam = await startServer();
      expect(
        () =>
          new PrimarySession({
            host: sam.host,
            tcpPort: sam.port,
            udpPort: sam.udpPort,
            privateKey: "private",
            user: "only-user",
          }),
      ).toThrow(/USER and PASSWORD/i);
    });

    it("connects over TLS when requested", async () => {
      const sam = await FakeSamServer.startTls(TEST_CERT, TEST_KEY);
      servers.push(sam);
      const primary = new PrimarySession({
        host: sam.host,
        tcpPort: sam.port,
        udpPort: sam.udpPort,
        privateKey: "private",
        tls: { rejectUnauthorized: false },
      });
      sessions.push(primary);

      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );
      expect(streamSession).toBeDefined();
      const hello = await sam.waitForCommand(
        (cmd) => cmd.name === "HELLO VERSION",
      );
      expect(hello.line).toContain("HELLO VERSION");
    });

    it("sends PING keepalive on the control socket and handles PONG", async () => {
      const sam = await startServer();
      const primary = new PrimarySession({
        host: sam.host,
        tcpPort: sam.port,
        udpPort: sam.udpPort,
        privateKey: "private",
        keepaliveMs: 20,
      });
      sessions.push(primary);
      await withTimeout(primary.getOrCreateSubsession("app", "STREAM"));
      const ping = await withTimeout(
        sam.waitForCommand((cmd) => cmd.name === "PING"),
      );
      expect(ping.line).toMatch(/^PING \d+$/);
      await sleep(60);
      const pingCount = sam.commands.filter(
        (cmd) => cmd.name === "PING",
      ).length;
      expect(pingCount).toBeGreaterThanOrEqual(2);
      primary.close();
      await sleep(30);
      const countAtClose = sam.commands.filter(
        (cmd) => cmd.name === "PING",
      ).length;
      await sleep(60);
      expect(
        sam.commands.filter((cmd) => cmd.name === "PING").length,
      ).toBe(countAtClose);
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
    it("rejects createStream when the SAM socket closes without STREAM STATUS", async () => {
      const sam = await startServer();
      sam.onStreamConnect = (connection) => {
        connection.socket.end();
      };
      const primary = makePrimary(sam);
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );

      await expect(
        withTimeout(
          streamSession.createStream({
            destination: "example.i2p",
            fromPort: 0,
            toPort: 0,
          }),
          400,
        ),
      ).rejects.toThrow(/closed|STREAM/i);
    });

    it("includes MESSAGE in STREAM STATUS errors", async () => {
      const sam = await startServer();
      sam.onStreamConnect = (connection, _command, s) => {
        s.completeStreamConnect(
          connection,
          'STREAM STATUS RESULT=I2P_ERROR MESSAGE="boom detail"\n',
        );
      };
      const primary = makePrimary(sam);
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );

      await expect(
        withTimeout(
          streamSession.createStream({
            destination: "example.i2p",
            fromPort: 0,
            toPort: 0,
          }),
        ),
      ).rejects.toThrow(/boom detail/);
    });

    it("does not send QUIT bytes into an established stream", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );
      const stream = await withTimeout(
        streamSession.createStream({
          destination: "example.i2p",
          fromPort: 0,
          toPort: 0,
        }),
      );
      stream.destroy();
      await sleep(50);
      expect(sam.streamData).toHaveLength(0);
    });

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
          destination: "example.i2p",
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

      sam.completeStreamAccept(
        pending.connection,
        "DEST FROM_PORT=0 TO_PORT=0\nhello",
      );

      await withTimeout(streamPromise);
      expect(accept.getDestination()).toBe("DEST");
      expect((await withTimeout(dataPromise)).toString()).toBe("hello");
    });

    it("keeps ACCEPT sockets in protocol mode until the destination line", async () => {
      const sam = await startServer();
      const accept = new StreamAcceptSocket({
        host: sam.host,
        port: sam.port,
        sessionId: "accept-harness-mode",
        fromPort: 0,
      });
      sockets.push(accept);
      await sam.waitForPendingAccept("accept-harness-mode");

      // Bypass Duplex write queuing to simulate a misbehaving client sending
      // bytes before the destination line arrives.
      (
        accept as unknown as { socket: { write(data: string): void } }
      ).socket.write("EARLY\n");
      await sam.waitForCommand((command) => command.name === "EARLY");
      expect(sam.streamData).toHaveLength(0);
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
      sam.completeStreamAccept(
        pending.connection,
        "TO_PORT=0\nhello",
      );

      await withTimeout(streamPromise);
      expect(accept.getDestination()).toBe("DEST");
      expect((await withTimeout(dataPromise)).toString()).toBe("hello");
    });

    it("accepts a STREAM ACCEPT connection targeting port 0", async () => {
      const sam = await startServer();
      const accept = new StreamAcceptSocket({
        host: sam.host,
        port: sam.port,
        sessionId: "accept-port-zero",
        fromPort: 13,
      });
      sockets.push(accept);
      const pending = await sam.waitForPendingAccept("accept-port-zero");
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

      sam.completeStreamAccept(
        pending.connection,
        "DEST FROM_PORT=0 TO_PORT=0\nhello",
      );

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

      sam.completeStreamAccept(
        pending.connection,
        "DEST FROM_PORT=0 TO_PORT=0\nhello",
      );

      const result = await withTimeout(dataPromise);
      expect(result.toString()).toBe("hello");
      expect(acceptedSocket?.getDestination()).toBe("DEST");
    });
  });

  describe("subsession lifecycle and session config", () => {
    it("uses recommended encryption and tunnel defaults in SESSION CREATE", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      await withTimeout(primary.getOrCreateSubsession("app", "STREAM"));

      const createCommand = await sam.waitForCommand(
        (cmd) => cmd.name === "SESSION CREATE",
      );
      expect(createCommand.args["i2cp.leaseSetEncType"]).toBe("4");
      expect(createCommand.args["inbound.quantity"]).toBe("2");
      expect(createCommand.args["outbound.quantity"]).toBe("2");
    });

    it("keys subsessions by application, style, and listen port", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);

      const port13 = await withTimeout(
        primary.getOrCreateSubsession("app", "DATAGRAM", 13),
      );
      const port14 = await withTimeout(
        primary.getOrCreateSubsession("app", "DATAGRAM", 14),
      );
      expect(port13).not.toBe(port14);

      const addCommands = sam.commands.filter(
        (cmd) => cmd.name === "SESSION ADD" && cmd.args.STYLE === "DATAGRAM",
      );
      expect(addCommands).toHaveLength(2);
      expect(addCommands.map((cmd) => cmd.args.LISTEN_PORT).sort()).toEqual([
        "13",
        "14",
      ]);
      expect(new Set(addCommands.map((cmd) => cmd.args.ID)).size).toBe(2);
    });

    it("deduplicates concurrent requests for the same subsession", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);

      const [a, b] = await withTimeout(
        Promise.all([
          primary.getOrCreateSubsession("same", "STREAM"),
          primary.getOrCreateSubsession("same", "STREAM"),
        ]),
      );
      expect(a).toBe(b);
      const addCommands = sam.commands.filter(
        (cmd) => cmd.name === "SESSION ADD" && cmd.args.STYLE === "STREAM",
      );
      expect(addCommands).toHaveLength(1);
    });

    it("allocates unique default listen ports for multiple STREAM subsessions", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);

      const first = await withTimeout(
        primary.getOrCreateSubsession("first-app", "STREAM"),
      );
      const second = await withTimeout(
        primary.getOrCreateSubsession("second-app", "STREAM"),
      );
      expect(first).not.toBe(second);
      const addCommands = sam.commands.filter(
        (cmd) => cmd.name === "SESSION ADD" && cmd.args.STYLE === "STREAM",
      );
      expect(addCommands).toHaveLength(2);
      const listenPorts = addCommands.map(
        (cmd) => cmd.args.LISTEN_PORT ?? cmd.args.FROM_PORT ?? "0",
      );
      expect(new Set(listenPorts).size).toBe(2);
      expect(listenPorts).toContain("0");
      expect(new Set(addCommands.map((cmd) => cmd.args.ID)).size).toBe(2);
    });

    it("allocates unique default listen ports for DATAGRAM and RAW subsessions", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);

      await withTimeout(primary.getOrCreateSubsession("d1", "DATAGRAM"));
      await withTimeout(primary.getOrCreateSubsession("d2", "DATAGRAM"));
      await withTimeout(primary.getOrCreateSubsession("r1", "RAW"));
      await withTimeout(primary.getOrCreateSubsession("r2", "RAW"));

      const commands = sam.commands.filter(
        (cmd) => cmd.name === "SESSION ADD",
      );
      const portsFor = (style: string) =>
        commands
          .filter((cmd) => cmd.args.STYLE === style)
          .map(
            (cmd) => cmd.args.LISTEN_PORT ?? cmd.args.FROM_PORT ?? "0",
          );
      const datagramPorts = portsFor("DATAGRAM");
      const rawPorts = portsFor("RAW");
      expect(new Set(datagramPorts).size).toBe(2);
      expect(new Set(rawPorts).size).toBe(2);
      expect(datagramPorts).toContain("0");
      expect(rawPorts).toContain("0");
    });

    it("sends SESSION REMOVE and allows recreating a closed subsession", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);

      const first = await withTimeout(
        primary.getOrCreateSubsession("recreate", "DATAGRAM", 13),
      );
      await withTimeout(first.close());
      expect(
        sam.commands.some(
          (cmd) =>
            cmd.name === "SESSION REMOVE" &&
            (cmd.args.ID ?? "").startsWith("recreate-DATAGRAM-"),
        ),
      ).toBe(true);

      const second = await withTimeout(
        primary.getOrCreateSubsession("recreate", "DATAGRAM", 13),
      );
      expect(second).not.toBe(first);
      const addCommands = sam.commands.filter(
        (cmd) =>
          cmd.name === "SESSION ADD" && cmd.args.STYLE === "DATAGRAM",
      );
      expect(addCommands).toHaveLength(2);
    });

    it("does not send SESSION REMOVE after PrimarySession.close", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const subsession = await withTimeout(
        primary.getOrCreateSubsession("closed-parent", "DATAGRAM", 13),
      );
      primary.close();
      await withTimeout(subsession.close(), 200);
      expect(
        sam.commands.some((cmd) => cmd.name === "SESSION REMOVE"),
      ).toBe(false);
    });

    it("still closes locally when SESSION REMOVE fails", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const subsession = await withTimeout(
        primary.getOrCreateSubsession("remove-fail", "DATAGRAM", 13),
      );
      sam.sessionAddResult = "I2P_ERROR";
      await expect(
        withTimeout(subsession.close(), 300),
      ).rejects.toThrow(/I2P_ERROR/);
      // Local port/cache should be released so recreation succeeds.
      sam.sessionAddResult = "OK";
      const recreated = await withTimeout(
        primary.getOrCreateSubsession("remove-fail", "DATAGRAM", 13),
      );
      expect(recreated).not.toBe(subsession);
    });

    it("rejects forbidden RAW protocol values", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      for (const protocol of [6, 17, 19, 20, 300]) {
        await expect(
          primary.getOrCreateSubsession("raw-bad", "RAW", undefined, {
            protocol,
          }),
        ).rejects.toThrow(/Invalid RAW protocol/i);
      }
      expect(
        sam.commands.some((cmd) => cmd.name === "SESSION ADD"),
      ).toBe(false);
    });

    it("rejects invalid session option keys", async () => {
      const sam = await startServer();
      expect(
        () =>
          new PrimarySession({
            host: sam.host,
            tcpPort: sam.port,
            udpPort: sam.udpPort,
            privateKey: "private",
            options: { "bad key": "value" },
          }),
      ).toThrow(/invalid.*option/i);
    });

    it("rejects subsession names containing whitespace before sending commands", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);

      await expect(
        withTimeout(primary.getOrCreateSubsession("bad name", "STREAM")),
      ).rejects.toThrow(/whitespace|invalid/i);
      expect(
        sam.commands.some((cmd) => cmd.name === "SESSION ADD"),
      ).toBe(false);
    });
  });

  describe("generateDestination", () => {
    const makeDestinationReply = () => {
      const { destination, privateSigningKey } = generateLocalDestination(
        SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519,
      );
      const privateKey = bufferDestinationToString(
        Buffer.concat([
          destination.buffer,
          Buffer.alloc(256),
          Buffer.from(privateSigningKey),
        ]),
      );
      return { destination, privateSigningKey, privateKey };
    };

    it("parses a valid DEST REPLY", async () => {
      const sam = await startServer();
      const { destination, privateSigningKey, privateKey } =
        makeDestinationReply();
      sam.destGenerateHandler = (connection, _command, s) => {
        s.writeToConnection(
          connection,
          `DEST REPLY PUB=${destination.string} PRIV=${privateKey}\n`,
        );
      };

      const result = await withTimeout(
        generateDestination({ host: sam.host, port: sam.port }),
      );
      expect(result.public).toBe(destination.string);
      expect(result.private).toBe(privateKey);
      expect(result.address).toBe(`${destination.b32}.b32.i2p`);
      expect(result.signingPrivateKey.equals(Buffer.from(privateSigningKey))).toBe(
        true,
      );
    });

    it("rejects when the connection closes after HELLO", async () => {
      const sam = await startServer();
      sam.destGenerateHandler = (connection) => {
        connection.socket.end();
      };

      await expect(
        withTimeout(
          generateDestination({ host: sam.host, port: sam.port }),
          300,
        ),
      ).rejects.toThrow(/closed/i);
    });

    it("sends credentials in the HELLO for DEST GENERATE", async () => {
      const sam = await startServer();
      const { destination, privateKey } = makeDestinationReply();
      sam.destGenerateHandler = (connection, _command, s) => {
        s.writeToConnection(
          connection,
          `DEST REPLY PUB=${destination.string} PRIV=${privateKey}\n`,
        );
      };
      await withTimeout(
        generateDestination({
          host: sam.host,
          port: sam.port,
          user: 'u"ser',
          password: "p\\ass",
        }),
      );
      const hello = await sam.waitForCommand(
        (cmd) => cmd.name === "HELLO VERSION",
      );
      expect(hello.line).toContain(
        'USER="u\\"ser" PASSWORD="p\\\\ass"',
      );
    });

    it("rejects after the configured timeout", async () => {
      const sam = await startServer();
      sam.destGenerateHandler = () => {};

      await expect(
        withTimeout(
          generateDestination({
            host: sam.host,
            port: sam.port,
            timeoutMs: 50,
          }),
          400,
        ),
      ).rejects.toThrow(/timed out generating destination/i);
    });

    it("rejects invalid DEST REPLY key material instead of throwing", async () => {
      const sam = await startServer();
      sam.destGenerateHandler = (connection, _command, s) => {
        s.writeToConnection(connection, "DEST REPLY PUB=invalid PRIV=invalid\n");
      };

      await expect(
        withTimeout(
          generateDestination({ host: sam.host, port: sam.port }),
          300,
        ),
      ).rejects.toThrow(/too few bytes|invalid|destination/i);
    });
  });

  describe("name lookup", () => {
    it("resolves concurrent lookups using the NAME field", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const lookupCommands: (typeof sam.commands)[number][] = [];
      sam.namingLookupHandler = (command, s) => {
        lookupCommands.push(command);
        if (lookupCommands.length < 2) return;
        const a = lookupCommands.find(
          (cmd) => cmd.args.NAME === "a.i2p",
        )!;
        const b = lookupCommands.find(
          (cmd) => cmd.args.NAME === "b.i2p",
        )!;
        // Respond out of order to verify correlation by NAME.
        s.respondToCommand(
          b,
          "NAMING REPLY RESULT=OK NAME=b.i2p VALUE=BBBB\n",
        );
        s.respondToCommand(
          a,
          "NAMING REPLY RESULT=OK NAME=a.i2p VALUE=AAAA\n",
        );
      };

      const aPromise = primary.nameLookup("a.i2p");
      const bPromise = primary.nameLookup("b.i2p");
      expect(await withTimeout(aPromise)).toBe("AAAA");
      expect(await withTimeout(bPromise)).toBe("BBBB");
    });

    it("times out lookups that never receive a reply", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      sam.namingLookupHandler = () => {};

      await expect(
        withTimeout(primary.nameLookup("slow.i2p", 50), 200),
      ).rejects.toThrow(/NAMING LOOKUP timed out/i);
    });

    it("returns a full base64 destination without a lookup", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const { destination } = generateLocalDestination(
        SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519,
      );

      const result = await withTimeout(
        primary.nameLookup(destination.string),
      );
      expect(result).toBe(destination.string);
      expect(
        sam.commands.some((cmd) => cmd.name === "NAMING LOOKUP"),
      ).toBe(false);
    });

    it("rejects names containing whitespace", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);

      await expect(
        withTimeout(primary.nameLookup("bad name.i2p")),
      ).rejects.toThrow(/whitespace|invalid/i);
    });

    it("surfaces KEY_NOT_FOUND when MESSAGE is omitted", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      sam.namingLookupHandler = (command, s) => {
        s.respondToCommand(
          command,
          `NAMING REPLY RESULT=KEY_NOT_FOUND NAME=${command.args.NAME}\n`,
        );
      };

      await expect(
        withTimeout(primary.nameLookup("missing.i2p")),
      ).rejects.toThrow(/KEY_NOT_FOUND/);
    });

    it("caches successful lookups", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      let lookupCount = 0;
      sam.namingLookupHandler = (command, s) => {
        lookupCount++;
        s.respondToCommand(
          command,
          `NAMING REPLY RESULT=OK NAME=${command.args.NAME} VALUE=AAAA\n`,
        );
      };

      expect(await withTimeout(primary.nameLookup("cached.i2p"))).toBe(
        "AAAA",
      );
      expect(await withTimeout(primary.nameLookup("cached.i2p"))).toBe(
        "AAAA",
      );
      expect(lookupCount).toBe(1);
    });

    it("deduplicates concurrent lookups for the same name", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      let lookupCount = 0;
      sam.namingLookupHandler = (command, s) => {
        lookupCount++;
        setTimeout(() => {
          s.respondToCommand(
            command,
            `NAMING REPLY RESULT=OK NAME=${command.args.NAME} VALUE=AAAA\n`,
          );
        }, 10);
      };

      const first = primary.nameLookup("duplicate.i2p");
      const second = primary.nameLookup("duplicate.i2p");
      expect(await withTimeout(first)).toBe("AAAA");
      expect(await withTimeout(second)).toBe("AAAA");
      expect(lookupCount).toBe(1);
    });

    it("rejects pending lookups when the control socket closes", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      sam.namingLookupHandler = () => {};

      const lookup = primary.nameLookup("pending.i2p", 5000);
      await sam.waitForCommand(
        (command) =>
          command.name === "NAMING LOOKUP" &&
          command.args.NAME === "pending.i2p",
      );
      primary.close();
      await expect(withTimeout(lookup, 300)).rejects.toThrow(/closed/i);
    });

    it("ignores late replies from timed-out lookups", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const requests: (typeof sam.commands)[number][] = [];
      sam.namingLookupHandler = (command, s) => {
        requests.push(command);
        if (requests.length === 1) {
          setTimeout(() => {
            s.respondToCommand(
              command,
              "NAMING REPLY RESULT=OK NAME=late.i2p VALUE=OLD_\n",
            );
          }, 60);
        } else if (requests.length >= 2) {
          s.respondToCommand(
            command,
            "NAMING REPLY RESULT=OK NAME=late.i2p VALUE=NEW_\n",
          );
        }
      };

      await expect(
        withTimeout(primary.nameLookup("late.i2p", 30), 300),
      ).rejects.toThrow(/timed out/i);
      const second = primary.nameLookup("late.i2p", 1000);
      expect(await withTimeout(second, 500)).toBe("NEW_");
      expect(requests.length).toBeGreaterThanOrEqual(2);
    });

    it("parses NAMING LOOKUP OPTIONS=true replies", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      sam.namingLookupHandler = (command, s) => {
        s.respondToCommand(
          command,
          `NAMING REPLY RESULT=OK NAME=${command.args.NAME} VALUE=AAAA OPTION:_smtp._tcp="1 86400 0 0 25 bbbb.b32.i2p" OPTION:foo="bar baz"\n`,
        );
      };

      const result = await withTimeout(
        primary.nameLookup("service.i2p", { options: true }),
      );
      expect(result).toEqual({
        destination: "AAAA",
        options: {
          "_smtp._tcp": "1 86400 0 0 25 bbbb.b32.i2p",
          foo: "bar baz",
        },
      });
      const command = sam.commands.find(
        (cmd) => cmd.name === "NAMING LOOKUP",
      );
      expect(command?.line).toContain("OPTIONS=true");
    });

    it("performs options lookup for a full base64 destination", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const { destination } = generateLocalDestination(
        SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519,
      );
      sam.namingLookupHandler = (command, s) => {
        s.respondToCommand(
          command,
          `NAMING REPLY RESULT=OK NAME=${destination.string} VALUE=${destination.string}\n`,
        );
      };

      const result = await withTimeout(
        primary.nameLookup(destination.string, { options: true }),
      );
      expect(result.destination).toBe(destination.string);
      expect(
        sam.commands.some((cmd) => cmd.name === "NAMING LOOKUP"),
      ).toBe(true);
    });

    it("surfaces LEASESET_NOT_FOUND for options lookups", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      sam.namingLookupHandler = (command, s) => {
        s.respondToCommand(
          command,
          `NAMING REPLY RESULT=LEASESET_NOT_FOUND NAME=${command.args.NAME}\n`,
        );
      };

      await expect(
        withTimeout(primary.nameLookup("missing.i2p", { options: true })),
      ).rejects.toThrow(/LEASESET_NOT_FOUND/);
    });

    it("serializes lookups with conflicting OPTIONS flags for the same name", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const requests: (typeof sam.commands)[number][] = [];
      sam.namingLookupHandler = (command, s) => {
        requests.push(command);
        if (requests.length === 1) {
          setTimeout(() => {
            s.respondToCommand(
              command,
              "NAMING REPLY RESULT=OK NAME=conflict.i2p VALUE=AAAA\n",
            );
          }, 10);
        } else {
          s.respondToCommand(
            command,
            "NAMING REPLY RESULT=OK NAME=conflict.i2p VALUE=BBBB OPTION:k=v\n",
          );
        }
      };

      const plain = primary.nameLookup("conflict.i2p");
      const withOptions = primary.nameLookup("conflict.i2p", {
        options: true,
      });
      expect(await withTimeout(plain)).toBe("AAAA");
      expect(await withTimeout(withOptions)).toEqual({
        destination: "BBBB",
        options: { k: "v" },
      });
      expect(requests).toHaveLength(2);
      expect(requests[0].line).not.toContain("OPTIONS=true");
      expect(requests[1].line).toContain("OPTIONS=true");
    });

    it("does not share cached lookups across different SAM servers", async () => {
      const sam1 = await startServer();
      const sam2 = await startServer();
      const primary1 = makePrimary(sam1);
      const primary2 = makePrimary(sam2);
      sam1.namingLookupHandler = (command, s) => {
        s.respondToCommand(
          command,
          `NAMING REPLY RESULT=OK NAME=${command.args.NAME} VALUE=AAAA\n`,
        );
      };
      sam2.namingLookupHandler = (command, s) => {
        s.respondToCommand(
          command,
          `NAMING REPLY RESULT=OK NAME=${command.args.NAME} VALUE=BBBB\n`,
        );
      };

      expect(await withTimeout(primary1.nameLookup("shared.i2p"))).toBe(
        "AAAA",
      );
      expect(await withTimeout(primary2.nameLookup("shared.i2p"))).toBe(
        "BBBB",
      );
    });
  });

  describe("destination validation", () => {
    it("rejects stream destinations containing whitespace", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );

      await expect(
        streamSession.createStream({
          destination: "bad destination",
          fromPort: 0,
          toPort: 0,
        }),
      ).rejects.toThrow(/whitespace|invalid/i);
      expect(
        sam.commands.some((cmd) => cmd.name === "STREAM CONNECT"),
      ).toBe(false);
    });

    it("pads base64 destinations when opening a stream", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const { destination } = generateLocalDestination(
        SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519,
      );
      const unpadded = destination.string.replace(/=+$/, "");
      expect(unpadded.length % 4).not.toBe(0);
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );

      await withTimeout(
        streamSession.createStream({
          destination: unpadded,
          fromPort: 0,
          toPort: 0,
        }),
      );
      const command = await sam.waitForCommand(
        (cmd) => cmd.name === "STREAM CONNECT",
      );
      expect(command.args.DESTINATION).toBe(destination.string);
    });

    it("rejects datagram destinations containing whitespace", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const datagramSession = await withTimeout(
        primary.getOrCreateSubsession("app", "DATAGRAM"),
      );

      await expect(
        datagramSession.sendRepliableDatagram(
          "bad destination",
          1,
          2,
          Buffer.from("hello"),
        ),
      ).rejects.toThrow(/whitespace|invalid/i);
      expect(sam.datagrams.length).toBe(0);
    });

    it("pads base64 destinations when sending datagrams", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const { destination } = generateLocalDestination(
        SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519,
      );
      const unpadded = destination.string.replace(/=+$/, "");
      const rawSession = await withTimeout(
        primary.getOrCreateSubsession("app", "RAW"),
      );

      rawSession.sendRawDatagram(unpadded, 1, 2, Buffer.from("hello"));
      const datagram = await sam.waitForUdpDatagram();
      const header = datagram.toString("utf8").split("\n")[0];
      expect(header.split(" ")[2]).toBe(destination.string);
    });

    it("extracts the Ed25519 signing key and rejects invalid blobs", () => {
      const { destination, privateSigningKey, publicSigningKey } =
        generateLocalDestination(SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519);
      expect(publicSigningKey.byteLength).toBe(32);
      const makeBlob = (signingKey: Uint8Array, destBuffer = destination.buffer) =>
        bufferDestinationToString(
          Buffer.concat([
            destBuffer,
            Buffer.alloc(256),
            Buffer.from(signingKey),
          ]),
        );
      const validPrivate = makeBlob(privateSigningKey);
      expect(
        extractSigningPrivateKey(destination.string, validPrivate).equals(
          Buffer.from(privateSigningKey),
        ),
      ).toBe(true);

      const truncated = bufferDestinationToString(
        Buffer.concat([destination.buffer, Buffer.alloc(10)]),
      );
      expect(() =>
        extractSigningPrivateKey(destination.string, truncated),
      ).toThrow(/too short/i);

      const { destination: dsaDestination } = generateLocalDestination(
        SIGNING_PUBLIC_KEY_TYPE.DSA_SHA1,
      );
      const dsaPrivate = bufferDestinationToString(
        Buffer.concat([
          dsaDestination.buffer,
          Buffer.alloc(256),
          Buffer.alloc(20),
        ]),
      );
      expect(() =>
        extractSigningPrivateKey(dsaDestination.string, dsaPrivate),
      ).toThrow(/Ed25519|Unsupported/i);

      const { destination: otherDestination } = generateLocalDestination(
        SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519,
      );
      expect(() =>
        extractSigningPrivateKey(destination.string, validPrivate),
      ).not.toThrow();
      expect(() =>
        extractSigningPrivateKey(otherDestination.string, validPrivate),
      ).toThrow(/match/i);

      const wrongSigningKey = makeBlob(Buffer.alloc(32, 1));
      expect(() =>
        extractSigningPrivateKey(destination.string, wrongSigningKey),
      ).toThrow(/match/i);
    });

    it("rejects invalid non-hostname destinations before sending", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );

      await expect(
        streamSession.createStream({
          destination: "not-a-destination",
          fromPort: 0,
          toPort: 0,
        }),
      ).rejects.toThrow(/invalid destination/i);
      expect(
        sam.commands.some((cmd) => cmd.name === "STREAM CONNECT"),
      ).toBe(false);
    });
  });

  describe("stream Duplex behavior", () => {
    it("queues writes made before STREAM STATUS and flushes them after ready", async () => {
      const sam = await startServer();
      const stream = new StreamSocket({
        host: sam.host,
        port: sam.port,
        fromPort: 0,
        toPort: 0,
        destination: "example.i2p",
        sessionId: "direct-connect",
      });
      const streamReady = new Promise<void>((resolve) => {
        stream.once("stream", () => resolve());
      });
      const writeCallback = new Promise<void>((resolve, reject) => {
        stream.write(Buffer.from("early"), (error?: Error | null) => {
          if (error) reject(error);
          else resolve();
        });
      });

      await withTimeout(streamReady);
      await withTimeout(writeCallback);
      const data = await withTimeout(
        sam.waitForStreamData((_id, chunk) => chunk.toString() === "early"),
      );
      expect(data.toString()).toBe("early");
      stream.destroy();
    });

    it("preserves order for multiple writes queued before stream ready", async () => {
      const sam = await startServer();
      sam.onStreamConnect = (connection, _command, s) => {
        setTimeout(() => s.completeStreamConnect(connection), 10);
      };
      const stream = new StreamSocket({
        host: sam.host,
        port: sam.port,
        fromPort: 0,
        toPort: 0,
        destination: "example.i2p",
        sessionId: "queued-writes",
      });
      const firstCallback = new Promise<void>((resolve, reject) => {
        stream.write(Buffer.from("one"), (error?: Error | null) =>
          error ? reject(error) : resolve(),
        );
      });
      const secondCallback = new Promise<void>((resolve, reject) => {
        stream.write(Buffer.from("two"), (error?: Error | null) =>
          error ? reject(error) : resolve(),
        );
      });
      const dataPromise = sam.waitForStreamData((_id, data) =>
        data.toString().includes("onetwo"),
      );
      await withTimeout(Promise.all([firstCallback, secondCallback]));
      const data = await withTimeout(dataPromise);
      expect(data.toString()).toBe("onetwo");
      stream.destroy();
    });

    it("waits for drain under write backpressure", async () => {
      const sam = await startServer();
      let serverConnection:
        | {
            socket: {
              pause(): void;
              resume(): void;
            };
          }
        | undefined;
      sam.onStreamConnect = (connection, _command, s) => {
        serverConnection = connection;
        s.completeStreamConnect(connection);
        connection.socket.pause();
      };
      const stream = new StreamSocket({
        host: sam.host,
        port: sam.port,
        fromPort: 0,
        toPort: 0,
        destination: "example.i2p",
        sessionId: "drain-test",
      });
      await withTimeout(
        new Promise<void>((resolve) => stream.once("stream", resolve)),
      );
      const chunk = Buffer.alloc(64 * 1024, 0x61);
      let writtenChunks = 0;
      let sawBackpressure = false;
      for (let i = 0; i < 512; i++) {
        const ok = stream.write(chunk);
        writtenChunks++;
        if (!ok) {
          sawBackpressure = true;
          break;
        }
      }
      expect(sawBackpressure).toBe(true);
      const drainPromise = new Promise<void>((resolve) =>
        stream.once("drain", () => resolve()),
      );
      setTimeout(() => serverConnection!.socket.resume(), 20);
      await withTimeout(drainPromise, 3000);
      await withTimeout(
        new Promise<void>((resolve, reject) => {
          const check = () => {
            const totalBytes = sam.streamData.reduce(
              (sum, entry) => sum + entry.data.byteLength,
              0,
            );
            if (totalBytes >= writtenChunks * chunk.byteLength) {
              resolve();
            } else {
              setTimeout(check, 10);
            }
          };
          setTimeout(() => reject(new Error("Timed out draining data")), 3000);
          check();
        }),
        3500,
      );
      stream.destroy();
    });

    it("supports TLS for stream CONNECT and ACCEPT", async () => {
      const sam = await FakeSamServer.startTls(TEST_CERT, TEST_KEY);
      servers.push(sam);
      sam.onStreamConnect = (connection, _command, s) => {
        s.completeStreamConnect(
          connection,
          Buffer.from("STREAM STATUS RESULT=OK\nhello-tls"),
        );
      };
      const primary = new PrimarySession({
        host: sam.host,
        tcpPort: sam.port,
        udpPort: sam.udpPort,
        privateKey: "private",
        tls: { rejectUnauthorized: false },
      });
      sessions.push(primary);
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );
      const stream = await withTimeout(
        streamSession.createStream({
          destination: "example.i2p",
          fromPort: 0,
          toPort: 0,
        }),
      );
      const data = await withTimeout(
        new Promise<Buffer>((resolve) => {
          stream.once("data", (chunk: Buffer) => resolve(chunk));
        }),
      );
      expect(data.toString()).toBe("hello-tls");
      stream.destroy();

      const accept = new StreamAcceptSocket({
        host: sam.host,
        port: sam.port,
        sessionId: "tls-accept",
        fromPort: 0,
        tls: { rejectUnauthorized: false },
      });
      sockets.push(accept);
      const pending = await sam.waitForPendingAccept("tls-accept");
      const acceptData = new Promise<Buffer>((resolve) => {
        accept.once("data", (chunk: Buffer) => resolve(chunk));
      });
      sam.completeStreamAccept(
        pending.connection,
        "DEST FROM_PORT=0 TO_PORT=0\naccepted-tls",
      );
      expect((await withTimeout(acceptData)).toString()).toBe("accepted-tls");
    });

    it("pauses and resumes readable stream data", async () => {
      const sam = await startServer();
      let serverConnection:
        | { socket: { write(data: string | Buffer): void } }
        | undefined;
      sam.onStreamConnect = (connection, _command, s) => {
        serverConnection = connection;
        s.completeStreamConnect(connection);
      };
      const primary = makePrimary(sam);
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM"),
      );
      const stream = await withTimeout(
        streamSession.createStream({
          destination: "example.i2p",
          fromPort: 0,
          toPort: 0,
        }),
      );
      const chunks: string[] = [];
      stream.on("data", (chunk: Buffer) => chunks.push(chunk.toString()));
      stream.pause();
      serverConnection!.socket.write("paused-data");
      await sleep(30);
      expect(chunks.join("")).toBe("");
      stream.resume();
      await withTimeout(
        new Promise<void>((resolve) => {
          const check = () => {
            if (chunks.join("").includes("paused-data")) resolve();
            else setTimeout(check, 5);
          };
          check();
        }),
      );
      expect(chunks.join("")).toBe("paused-data");
      stream.destroy();
    });

    it("emits finish, end, and close in order after end()", async () => {
      const sam = await startServer();
      const stream = new StreamSocket({
        host: sam.host,
        port: sam.port,
        fromPort: 0,
        toPort: 0,
        destination: "example.i2p",
        sessionId: "end-order",
      });
      await withTimeout(
        new Promise<void>((resolve) => stream.once("stream", resolve)),
      );
      const events: string[] = [];
      stream.on("finish", () => events.push("finish"));
      stream.on("end", () => events.push("end"));
      const closed = new Promise<void>((resolve) => {
        stream.once("close", () => {
          events.push("close");
          resolve();
        });
      });
      stream.resume();
      stream.end(Buffer.from("bye"));
      await withTimeout(closed);
      expect(events).toEqual(["finish", "end", "close"]);
    });

    it("retries ACCEPT after a wrong-port destination line", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const streamSession = await withTimeout(
        primary.getOrCreateSubsession("app", "STREAM", 13),
      );
      const firstPending = await sam.waitForPendingAccept();
      const receivedStreams = new Promise<StreamAcceptSocket>((resolve) => {
        streamSession.once("stream", resolve);
      });
      sam.completeStreamAccept(
        firstPending.connection,
        "DEST FROM_PORT=0 TO_PORT=14\nwrong",
      );
      const secondPending = await sam.waitForPendingAccept(undefined, 2500);
      sam.completeStreamAccept(
        secondPending.connection,
        "DEST FROM_PORT=0 TO_PORT=13\nright",
      );
      const accepted = await withTimeout(receivedStreams, 2500);
      const data = await withTimeout(
        new Promise<Buffer>((resolve) => {
          accepted.once("data", (chunk: Buffer) => resolve(chunk));
        }),
      );
      expect(accepted.getDestination()).toBe("DEST");
      expect(data.toString()).toBe("right");
      accepted.destroy();
    });

    it("supports pipe() with backpressure-compatible writes", async () => {
      const sam = await startServer();
      const streamSession = await withTimeout(
        makePrimary(sam).getOrCreateSubsession("app", "STREAM"),
      );
      const stream = await withTimeout(
        streamSession.createStream({
          destination: "example.i2p",
          fromPort: 0,
          toPort: 0,
        }),
      );
      const dataPromise = sam.waitForStreamData((_id, chunk) =>
        chunk.toString().includes("helloworld"),
      );
      Readable.from(["hello", "world"]).pipe(stream);
      const data = await withTimeout(dataPromise);
      expect(data.toString()).toBe("helloworld");
      stream.destroy();
    });

    it("supports async iteration over accepted stream data", async () => {
      const sam = await startServer();
      const accept = new StreamAcceptSocket({
        host: sam.host,
        port: sam.port,
        sessionId: "async-iter",
        fromPort: 0,
      });
      sockets.push(accept);
      const pending = await sam.waitForPendingAccept("async-iter");
      sam.completeStreamAccept(
        pending.connection,
        "DEST FROM_PORT=0 TO_PORT=0\nhello",
      );
      pending.connection.socket.end();

      const chunks: Buffer[] = [];
      for await (const chunk of accept) {
        chunks.push(Buffer.from(chunk));
      }
      expect(Buffer.concat(chunks).toString()).toBe("hello");
    });

    it("end() flushes queued writes before closing and never sends QUIT", async () => {
      const sam = await startServer();
      sam.onStreamConnect = (connection, _command, s) => {
        // Delay status so end()/write happen before stream is ready.
        setTimeout(() => s.completeStreamConnect(connection), 10);
      };
      const stream = new StreamSocket({
        host: sam.host,
        port: sam.port,
        fromPort: 0,
        toPort: 0,
        destination: "example.i2p",
        sessionId: "end-test",
      });
      const dataPromise = sam.waitForStreamData((_id, chunk) =>
        chunk.toString().includes("bye"),
      );
      stream.write(Buffer.from("bye"));
      stream.end();

      const data = await withTimeout(dataPromise);
      expect(data.toString()).toBe("bye");
      await sleep(30);
      expect(
        sam.streamData.some((entry) => entry.data.toString().includes("QUIT")),
      ).toBe(false);
    });
  });

  describe("datagram parsing", () => {
    it("sends HOST when creating datagram/RAW forwarding sessions", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);

      await withTimeout(primary.getOrCreateSubsession("app", "DATAGRAM"));
      const addCommand = await sam.waitForCommand(
        (cmd) =>
          cmd.name === "SESSION ADD" && cmd.args.STYLE === "DATAGRAM",
      );
      expect(addCommand.args.HOST).toBe("127.0.0.1");

      await withTimeout(primary.getOrCreateSubsession("app", "RAW"));
      const rawAddCommand = await sam.waitForCommand(
        (cmd) => cmd.name === "SESSION ADD" && cmd.args.STYLE === "RAW",
      );
      expect(rawAddCommand.args.HOST).toBe("127.0.0.1");
    });

    it("binds the UDP forwarding socket before SESSION ADD and keeps early datagrams", async () => {
      const sam = await startServer();
      sam.onSessionAdd = (command, _connection, s) => {
        const id = command.args.ID ?? "";
        expect(command.args.HOST).toBe("127.0.0.1");
        void s
          .sendToForwardPort(id, "DEST FROM_PORT=1 TO_PORT=2\nearly")
          .then(() => {
            s.respondToCommand(
              command,
              `SESSION STATUS RESULT=OK ID="${id}"\n`,
            );
          });
        return false;
      };
      const primary = makePrimary(sam);
      const datagramSession = await withTimeout(
        primary.getOrCreateSubsession("app", "DATAGRAM"),
      );
      const message = await withTimeout(
        new Promise<RepliableDatagramEvent>((resolve) => {
          datagramSession.once("repliableDatagram", resolve);
        }),
        500,
      );
      expect(message.payload.toString()).toBe("early");
    });

    it("supports RAW PROTOCOL/HEADER options and per-session protocol", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const rawSession = await withTimeout(
        primary.getOrCreateSubsession("raw-options", "RAW", 13, {
          protocol: 7,
          header: true,
        }),
      );
      const addCommand = await sam.waitForCommand(
        (cmd) =>
          cmd.name === "SESSION ADD" && cmd.args.STYLE === "RAW",
      );
      expect(addCommand.args.PROTOCOL).toBe("7");
      expect(addCommand.args.HEADER).toBe("true");
      const sessionId = addCommand.args.ID;

      rawSession.sendRawDatagram(
        "example.i2p",
        1,
        2,
        Buffer.from("raw"),
      );
      const sent = await sam.waitForUdpDatagram();
      expect(sent.toString("utf8").split("\n")[0]).toContain("PROTOCOL=7");

      const headerPromise = withTimeout(
        new Promise<{
          payload: Buffer;
          fromPort: number;
          toPort: number;
          protocol: number;
        }>((resolve) => {
          rawSession.once("rawDatagramHeader", resolve);
        }),
      );
      await sam.sendToForwardPort(
        sessionId,
        "PROTOCOL=7 FROM_PORT=11 TO_PORT=13\npayload",
      );
      const headerEvent = await headerPromise;
      expect(headerEvent.payload.toString()).toBe("payload");
      expect(headerEvent.fromPort).toBe(11);
      expect(headerEvent.toPort).toBe(13);
      expect(headerEvent.protocol).toBe(7);
    });

    it("appends SAM 3.3 datagram send options to repliable and raw headers", async () => {
      const sam = await startServer();
      const primary = makePrimary(sam);
      const datagramSession = await withTimeout(
        primary.getOrCreateSubsession("app", "DATAGRAM"),
      );
      await datagramSession.sendRepliableDatagram(
        "example.i2p",
        1,
        2,
        Buffer.from("one"),
        {
          sendTags: 12,
          tagThreshold: 8,
          expires: 30,
          sendLeaseSet: false,
        },
      );
      const repliableDatagram = await sam.waitForUdpDatagram();
      const repliableHeader = repliableDatagram.toString("utf8").split("\n")[0];
      expect(repliableHeader).toContain("SEND_TAGS=12");
      expect(repliableHeader).toContain("TAG_THRESHOLD=8");
      expect(repliableHeader).toContain("EXPIRES=30");
      expect(repliableHeader).toContain("SEND_LEASESET=false");

      const rawSession = await withTimeout(
        primary.getOrCreateSubsession("raw-app", "RAW"),
      );
      rawSession.sendRawDatagram(
        "example.i2p",
        1,
        2,
        Buffer.from("two"),
        { protocol: 7, expires: 5 },
      );
      const rawDatagram = await sam.waitForUdpDatagram((datagram) =>
        datagram.toString("utf8").endsWith("\ntwo"),
      );
      const rawHeader = rawDatagram.toString("utf8").split("\n")[0];
      expect(rawHeader).toContain("PROTOCOL=7");
      expect(rawHeader).toContain("EXPIRES=5");
    });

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
