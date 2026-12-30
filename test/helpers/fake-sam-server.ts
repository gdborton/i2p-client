import { EventEmitter } from "node:events";
import net from "node:net";
import tls from "node:tls";
import dgram from "node:dgram";

export type ParsedSamCommand = {
  connectionId: number;
  line: string;
  name: string;
  args: Record<string, string>;
};

export type FakeSamConnection = {
  id: number;
  socket: net.Socket;
  buffer: Buffer;
  streamMode: boolean;
};

type PendingAccept = {
  connection: FakeSamConnection;
  sessionId: string;
};

const TWO_WORD_COMMANDS = new Set([
  "HELLO VERSION",
  "SESSION CREATE",
  "SESSION ADD",
  "SESSION REMOVE",
  "STREAM CONNECT",
  "STREAM ACCEPT",
  "STREAM FORWARD",
  "NAMING LOOKUP",
  "DEST GENERATE",
  "DATAGRAM SEND",
  "RAW SEND",
]);

const parseSamCommand = (
  connectionId: number,
  line: string,
): ParsedSamCommand => {
  const tokens = line.trim().split(/\s+/);
  const first = tokens[0] ?? "";
  const second = tokens[1] ?? "";
  const possibleName = `${first} ${second}`.toUpperCase();
  let name: string;
  let argTokens: string[];
  if (TWO_WORD_COMMANDS.has(possibleName)) {
    name = possibleName;
    argTokens = tokens.slice(2);
  } else {
    name = first.toUpperCase();
    argTokens = tokens.slice(1);
  }
  const args: Record<string, string> = {};
  for (const token of argTokens) {
    const eq = token.indexOf("=");
    if (eq === -1) {
      if (token) args[token] = "";
      continue;
    }
    const key = token.slice(0, eq);
    let value = token.slice(eq + 1);
    if (value.startsWith('"') && value.endsWith('"')) {
      value = value.slice(1, -1);
    }
    args[key] = value;
  }
  return { connectionId, line, name, args };
};

export class FakeSamServer extends EventEmitter {
  public readonly host = "127.0.0.1";
  public port = 0;
  public udpPort = 0;

  public helloResult = "OK";
  public helloVersion = "3.3";
  public sessionCreateResult = "OK";
  public sessionCreateMessage: string | undefined;
  public sessionAddResult = "OK";
  public sessionAddMessage: string | undefined;

  public onSessionCreate:
    | ((
        command: ParsedSamCommand,
        connection: FakeSamConnection,
        server: FakeSamServer,
      ) => boolean | void)
    | undefined;

  public onSessionAdd:
    | ((
        command: ParsedSamCommand,
        connection: FakeSamConnection,
        server: FakeSamServer,
      ) => boolean | void)
    | undefined;

  public onStreamConnect:
    | ((
        connection: FakeSamConnection,
        command: ParsedSamCommand,
        server: FakeSamServer,
      ) => void | Promise<void>)
    | undefined;

  public namingLookupHandler:
    | ((
        command: ParsedSamCommand,
        server: FakeSamServer,
      ) => void | Promise<void>)
    | undefined;

  public destGenerateHandler:
    | ((
        connection: FakeSamConnection,
        command: ParsedSamCommand,
        server: FakeSamServer,
      ) => void | Promise<void>)
    | undefined;

  public commands: ParsedSamCommand[] = [];
  public datagrams: Buffer[] = [];
  public streamData: { connectionId: number; data: Buffer }[] = [];

  private tcpServer: net.Server;
  private udpServer: dgram.Socket;
  private connections = new Map<number, FakeSamConnection>();
  private nextConnectionId = 1;
  private pendingAccepts: PendingAccept[] = [];
  private forwardPorts = new Map<string, number>();

  private constructor(tlsOptions?: { key: string; cert: string }) {
    super();
    if (tlsOptions) {
      this.tcpServer = tls.createServer(tlsOptions, (socket) =>
        this.handleConnection(socket as net.Socket),
      );
    } else {
      this.tcpServer = net.createServer((socket) =>
        this.handleConnection(socket),
      );
    }
    this.udpServer = dgram.createSocket("udp4");
  }

  public static async start(): Promise<FakeSamServer> {
    const server = new FakeSamServer();
    await server.listen();
    return server;
  }

  public static async startTls(
    cert: string,
    key: string,
  ): Promise<FakeSamServer> {
    const server = new FakeSamServer({ cert, key });
    await server.listen();
    return server;
  }

  private async listen(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      this.tcpServer.once("error", reject);
      this.tcpServer.listen(0, this.host, () => {
        const address = this.tcpServer.address();
        if (typeof address === "object" && address) this.port = address.port;
        this.tcpServer.removeListener("error", reject);
        resolve();
      });
    });
    await new Promise<void>((resolve, reject) => {
      this.udpServer.once("error", reject);
      this.udpServer.bind(0, this.host, () => {
        const address = this.udpServer.address();
        if (typeof address === "object" && address) this.udpPort = address.port;
        this.udpServer.removeListener("error", reject);
        resolve();
      });
    });
    this.udpServer.on("message", (message, rinfo) => {
      this.datagrams.push(Buffer.from(message));
      this.emit("udpDatagram", Buffer.from(message), rinfo);
    });
  }

  private handleConnection(socket: net.Socket): void {
    const connection: FakeSamConnection = {
      id: this.nextConnectionId++,
      socket,
      buffer: Buffer.alloc(0),
      streamMode: false,
    };
    this.connections.set(connection.id, connection);
    socket.on("data", (data) => this.handleSocketData(connection, data));
    socket.on("error", () => {});
    socket.on("close", () => {
      this.connections.delete(connection.id);
      this.emit("connectionClosed", connection.id);
    });
  }

  private handleSocketData(connection: FakeSamConnection, data: Buffer): void {
    if (connection.streamMode) {
      const copy = Buffer.from(data);
      this.streamData.push({ connectionId: connection.id, data: copy });
      this.emit("streamData", connection.id, copy);
      return;
    }
    connection.buffer = Buffer.concat([connection.buffer, data]);
    // eslint-disable-next-line no-constant-condition
    while (true) {
      const newlineIndex = connection.buffer.indexOf(0x0a);
      if (newlineIndex === -1) return;
      const line = connection.buffer
        .subarray(0, newlineIndex)
        .toString("utf8")
        .replace(/\r$/, "");
      connection.buffer = connection.buffer.subarray(newlineIndex + 1);
      const command = parseSamCommand(connection.id, line);
      this.commands.push(command);
      this.emit("command", command);
      this.handleCommand(connection, command);
      if (connection.streamMode) {
        // Any bytes after the command belong to the stream.
        if (connection.buffer.length > 0) {
          const remainder = connection.buffer;
          connection.buffer = Buffer.alloc(0);
          this.handleSocketData(connection, remainder);
        }
        return;
      }
    }
  }

  private handleCommand(
    connection: FakeSamConnection,
    command: ParsedSamCommand,
  ): void {
    const respond = (line: string) => {
      if (!connection.socket.destroyed) connection.socket.write(line);
    };

    switch (command.name) {
      case "HELLO VERSION": {
        if (this.helloResult !== "OK") {
          respond(`HELLO REPLY RESULT=${this.helloResult}\n`);
          connection.socket.end();
        } else {
          respond(`HELLO REPLY RESULT=OK VERSION=${this.helloVersion}\n`);
        }
        return;
      }
      case "SESSION CREATE": {
        if (this.onSessionCreate) {
          const handled = this.onSessionCreate(command, connection, this);
          if (handled === false) return;
        }
        const message = this.sessionCreateMessage
          ? ` MESSAGE="${this.sessionCreateMessage}"`
          : "";
        respond(`SESSION STATUS RESULT=${this.sessionCreateResult}${message}\n`);
        return;
      }
      case "SESSION ADD": {
        const sessionId = command.args.ID ?? "";
        if (command.args.PORT) {
          const parsedPort = parseInt(command.args.PORT, 10);
          if (!Number.isNaN(parsedPort)) {
            this.forwardPorts.set(sessionId, parsedPort);
          }
        }
        if (this.onSessionAdd) {
          const handled = this.onSessionAdd(command, connection, this);
          if (handled === false) return;
        }
        const message = this.sessionAddMessage
          ? ` MESSAGE="${this.sessionAddMessage}"`
          : "";
        const idPart = sessionId ? ` ID="${sessionId}"` : "";
        respond(
          `SESSION STATUS RESULT=${this.sessionAddResult}${idPart}${message}\n`,
        );
        return;
      }
      case "SESSION REMOVE": {
        const sessionId = command.args.ID ?? "";
        const idPart = sessionId ? ` ID="${sessionId}"` : "";
        respond(
          `SESSION STATUS RESULT=${this.sessionAddResult}${idPart}\n`,
        );
        return;
      }
      case "STREAM CONNECT": {
        if (this.onStreamConnect) {
          void Promise.resolve(
            this.onStreamConnect(connection, command, this),
          ).catch((err) => this.emit("handlerError", err));
        } else {
          this.completeStreamConnect(connection);
        }
        return;
      }
      case "STREAM ACCEPT": {
        respond("STREAM STATUS RESULT=OK\n");
        // Per SAM v3, the socket is still in control/command state until the
        // destination line is sent for the accepted connection.
        const pending = {
          connection,
          sessionId: command.args.ID ?? "",
        };
        this.pendingAccepts.push(pending);
        this.emit("acceptPending", pending);
        return;
      }
      case "NAMING LOOKUP": {
        if (this.namingLookupHandler) {
          void Promise.resolve(
            this.namingLookupHandler(command, this),
          ).catch((err) => this.emit("handlerError", err));
        } else {
          respond(
            `NAMING REPLY RESULT=KEY_NOT_FOUND NAME=${command.args.NAME ?? ""} MESSAGE="not found"\n`,
          );
        }
        return;
      }
      case "DEST GENERATE": {
        if (this.destGenerateHandler) {
          void Promise.resolve(
            this.destGenerateHandler(connection, command, this),
          ).catch((err) => this.emit("handlerError", err));
        } else {
          respond("DEST REPLY PUB=invalid PRIV=invalid\n");
        }
        return;
      }
      case "PING": {
        const text = command.line.trim().slice(4).trim();
        respond(`PONG${text ? ` ${text}` : ""}\n`);
        return;
      }
      case "QUIT":
      case "STOP":
      case "EXIT": {
        respond(`${command.name} STATUS RESULT=OK\n`);
        connection.socket.end();
        return;
      }
      default: {
        respond(`${command.name} STATUS RESULT=I2P_ERROR MESSAGE="unsupported"\n`);
        return;
      }
    }
  }

  public writeToConnection(
    connection: FakeSamConnection,
    data: string | Buffer,
  ): void {
    connection.socket.write(data);
  }

  public respondToCommand(
    command: ParsedSamCommand,
    data: string | Buffer,
  ): void {
    const connection = this.connections.get(command.connectionId);
    if (!connection) {
      throw new Error(`Connection ${command.connectionId} is no longer open`);
    }
    this.writeToConnection(connection, data);
  }

  public completeStreamConnect(
    connection: FakeSamConnection,
    rawReply: string | Buffer = "STREAM STATUS RESULT=OK\n",
  ): void {
    connection.streamMode = true;
    this.writeToConnection(connection, rawReply);
  }

  public completeStreamAccept(
    connection: FakeSamConnection,
    destinationLineAndPayload: string | Buffer,
  ): void {
    this.writeToConnection(connection, destinationLineAndPayload);
    connection.streamMode = true;
  }

  public takePendingAccept(sessionId?: string): PendingAccept | undefined {
    const index = this.pendingAccepts.findIndex(
      (pending) => !sessionId || pending.sessionId === sessionId,
    );
    if (index === -1) return undefined;
    return this.pendingAccepts.splice(index, 1)[0];
  }

  public waitForPendingAccept(
    sessionId?: string,
    timeoutMs = 2000,
  ): Promise<PendingAccept> {
    const found = this.takePendingAccept(sessionId);
    if (found) return Promise.resolve(found);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.off("acceptPending", onPending);
        reject(new Error("Timed out waiting for pending STREAM ACCEPT"));
      }, timeoutMs);
      const onPending = () => {
        const next = this.takePendingAccept(sessionId);
        if (!next) return;
        clearTimeout(timer);
        this.off("acceptPending", onPending);
        resolve(next);
      };
      this.on("acceptPending", onPending);
    });
  }

  public waitForCommand(
    predicate: (command: ParsedSamCommand) => boolean,
    timeoutMs = 2000,
  ): Promise<ParsedSamCommand> {
    const existing = this.commands.find(predicate);
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.off("command", onCommand);
        reject(new Error("Timed out waiting for SAM command"));
      }, timeoutMs);
      const onCommand = (command: ParsedSamCommand) => {
        if (!predicate(command)) return;
        clearTimeout(timer);
        this.off("command", onCommand);
        resolve(command);
      };
      this.on("command", onCommand);
    });
  }

  public getForwardPort(sessionId: string): number {
    const port = this.forwardPorts.get(sessionId);
    if (port === undefined) {
      throw new Error(`No forward port recorded for session ${sessionId}`);
    }
    return port;
  }

  public async sendToForwardPort(
    sessionId: string,
    payload: string | Buffer,
  ): Promise<void> {
    const port = this.getForwardPort(sessionId);
    const buffer = typeof payload === "string" ? Buffer.from(payload) : payload;
    await new Promise<void>((resolve, reject) => {
      this.udpServer.send(buffer, port, this.host, (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  public waitForStreamData(
    predicate: (connectionId: number, data: Buffer) => boolean,
    timeoutMs = 2000,
  ): Promise<Buffer> {
    const existing = this.streamData.find((entry) =>
      predicate(entry.connectionId, entry.data),
    );
    if (existing) return Promise.resolve(existing.data);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.off("streamData", onData);
        reject(new Error("Timed out waiting for stream data"));
      }, timeoutMs);
      const onData = (connectionId: number, data: Buffer) => {
        if (!predicate(connectionId, data)) return;
        clearTimeout(timer);
        this.off("streamData", onData);
        resolve(data);
      };
      this.on("streamData", onData);
    });
  }

  public waitForUdpDatagram(
    predicate: (datagram: Buffer) => boolean = () => true,
    timeoutMs = 2000,
  ): Promise<Buffer> {
    const existing = this.datagrams.find(predicate);
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.off("udpDatagram", onDatagram);
        reject(new Error("Timed out waiting for UDP datagram"));
      }, timeoutMs);
      const onDatagram = (datagram: Buffer) => {
        if (!predicate(datagram)) return;
        clearTimeout(timer);
        this.off("udpDatagram", onDatagram);
        resolve(datagram);
      };
      this.on("udpDatagram", onDatagram);
    });
  }

  public async close(): Promise<void> {
    for (const connection of this.connections.values()) {
      connection.socket.destroy();
    }
    this.connections.clear();
    await new Promise<void>((resolve) => this.tcpServer.close(() => resolve()));
    await new Promise<void>((resolve) => this.udpServer.close(() => resolve()));
    this.removeAllListeners();
  }
}
