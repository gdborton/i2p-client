import EventEmitter from "node:events";
import { randomBytes } from "node:crypto";
import { Socket } from "node:net";
import dgram from "node:dgram";
import { connect as tlsConnect, type ConnectionOptions } from "node:tls";
import { Duplex } from "node:stream";

// @ts-expect-error
import split2 from "split2";
import TypedEmitter from "typed-emitter";
import { getPublicKey } from "@noble/ed25519";
import {
  b64stringToB32String,
  stringDestinationToBuffer,
} from "../../utils/utils.js";
import { Destination, SIGNING_PUBLIC_KEY_TYPE } from "../../protocol/Destination.js";
import { parseMessage, SamReplies } from "./sam-utils.js";
import QuickLRU from "quick-lru";

/**
 * Add base64 padding if missing.
 * I2P destinations are often stored without padding, but emissary's SAM requires it.
 */
function addBase64Padding(str: string): string {
  const remainder = str.length % 4;
  if (remainder === 0) return str;
  return str + "=".repeat(4 - remainder);
}

function escapeSamValue(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

export type SamConnectionOptions = {
  user?: string;
  password?: string;
  tls?: boolean | ConnectionOptions;
};

export type NameLookupOptions = {
  options?: boolean;
  timeoutMs?: number;
};

export type NameLookupResult = {
  destination: string;
  options: Record<string, string>;
};

function validateAuthOptions(user?: string, password?: string) {
  if (
    (user === undefined && password !== undefined) ||
    (user !== undefined && password === undefined)
  ) {
    throw new Error("SAM USER and PASSWORD must both be provided");
  }
}

function createSamSocket({
  host,
  port,
  user,
  password,
  tls,
}: {
  host: string;
  port: number;
} & SamConnectionOptions): Socket {
  validateAuthOptions(user, password);
  if (tls) {
    return tlsConnect({
      host,
      port,
      ...(typeof tls === "object" ? tls : {}),
    });
  }
  return new Socket();
}

function buildHelloLine(user?: string, password?: string): string {
  let hello = "HELLO VERSION MIN=3.1 MAX=3.3";
  if (user !== undefined && password !== undefined) {
    hello += ` USER="${escapeSamValue(user)}" PASSWORD="${escapeSamValue(password)}"`;
  }
  return hello;
}

function normalizeDestination(destination: string): string {
  if (typeof destination !== "string" || destination.length === 0) {
    throw new Error("Destination must be a non-empty string");
  }
  if (/[\s"\\]/.test(destination)) {
    throw new Error("Destination must not contain whitespace or quotes");
  }
  // Hostnames and b32/b33 addresses have dots; base64 destinations do not.
  if (destination.includes(".")) return destination;
  if (!isBase64Destination(destination)) {
    throw new Error("Invalid destination");
  }
  return addBase64Padding(destination);
}

function isBase64Destination(value: string): boolean {
  if (!/^[A-Za-z0-9\-~=]+$/.test(value)) return false;
  try {
    const padded = addBase64Padding(value);
    const buffer = stringDestinationToBuffer(padded);
    if (buffer.byteLength < 387) return false;
    const destination = new Destination(buffer);
    return destination.byteLength === buffer.byteLength;
  } catch {
    return false;
  }
}

function isVersionAtLeast(
  version: string,
  major: number,
  minor: number,
): boolean {
  const [versionMajor, versionMinor] = version.split(".").map((part) => {
    const parsed = parseInt(part, 10);
    return Number.isNaN(parsed) ? 0 : parsed;
  });
  if (versionMajor > major) return true;
  if (versionMajor < major) return false;
  return versionMinor >= minor;
}

export type DestinationConfig = {
  address: string;
  public: string;
  private: string;
  /** 32-byte signing private key for Ed25519 (SIGNATURE_TYPE=7) */
  signingPrivateKey: Buffer;
};

/**
 * Extract the signing private key from the SAM private key blob.
 *
 * The private key format is:
 * - Destination (variable length, 387+ bytes)
 * - Private Key (256 bytes, unused/zeros)
 * - Signing Private Key (32 bytes for Ed25519)
 */
export function extractSigningPrivateKey(
  publicKey: string,
  privateKey: string,
): Buffer {
  const publicBuffer = stringDestinationToBuffer(publicKey);
  const privateBuffer = stringDestinationToBuffer(privateKey);

  // The private key blob starts with the destination itself. Parse that to
  // determine the destination length and verify it matches the public key.
  const privateDestination = new Destination(privateBuffer);
  if (
    privateDestination.signingPublicKeyType !==
    SIGNING_PUBLIC_KEY_TYPE.EdDSA_SHA512_Ed25519
  ) {
    throw new Error(
      `Unsupported signing key type ${privateDestination.signingPublicKeyType}; expected Ed25519 (7)`,
    );
  }
  const publicDestination = new Destination(publicBuffer);
  if (!privateDestination.buffer.equals(publicDestination.buffer)) {
    throw new Error("Private key destination does not match public destination");
  }
  const destinationLength = privateDestination.byteLength;

  // The private key structure is:
  // [Destination][256-byte unused private key][Signing Private Key]
  const unusedPrivateKeyLength = 256;
  const signingKeyStart = destinationLength + unusedPrivateKeyLength;
  const signingKeyLength = 32;
  if (privateBuffer.byteLength < signingKeyStart + signingKeyLength) {
    throw new Error("Private key blob is too short for a signing private key");
  }

  // For Ed25519 (SIGNATURE_TYPE=7), the signing private key is 32 bytes
  const signingPrivateKey = Buffer.from(
    privateBuffer.subarray(
      signingKeyStart,
      signingKeyStart + signingKeyLength,
    ),
  );
  const derivedPublicKey = Buffer.from(getPublicKey(signingPrivateKey)).toString(
    "hex",
  );
  if (derivedPublicKey !== privateDestination.publicSigningKey) {
    throw new Error(
      "Signing private key does not match destination public key",
    );
  }
  return signingPrivateKey;
}

type SessionType = "STREAM" | "DATAGRAM" | "RAW";

export type SubsessionOptions = {
  toPort?: number;
  protocol?: number;
  header?: boolean;
};

export type DatagramSendOptions = {
  /** RAW sessions only. */
  protocol?: number;
  sendTags?: number;
  tagThreshold?: number;
  expires?: number;
  sendLeaseSet?: boolean;
};

function buildDatagramOptionString(
  options: DatagramSendOptions | undefined,
  allowProtocol: boolean,
): string {
  if (!options) return "";
  const parts: string[] = [];
  if (allowProtocol && options.protocol !== undefined) {
    parts.push(`PROTOCOL=${options.protocol}`);
  }
  if (options.sendTags !== undefined) {
    parts.push(`SEND_TAGS=${options.sendTags}`);
  }
  if (options.tagThreshold !== undefined) {
    parts.push(`TAG_THRESHOLD=${options.tagThreshold}`);
  }
  if (options.expires !== undefined) {
    parts.push(`EXPIRES=${options.expires}`);
  }
  if (options.sendLeaseSet !== undefined) {
    parts.push(`SEND_LEASESET=${options.sendLeaseSet ? "true" : "false"}`);
  }
  return parts.length > 0 ? ` ${parts.join(" ")}` : "";
}

const LOOKUP_CACHE_TTL_MS = 5 * 60 * 1000;
const cachedLookups = new QuickLRU<string, { value: string; expiresAt: number }>({
  maxSize: 1000,
});

type PendingLookup = {
  resolve: (value: string | NameLookupResult) => void;
  reject: (error: Error) => void;
  timer: NodeJS.Timeout;
  includeOptions: boolean;
};

type StaleWaiter = {
  resolve: () => void;
  reject: (error: Error) => void;
  timer: NodeJS.Timeout;
};

type StaleLookupEntry = {
  count: number;
  waiters: StaleWaiter[];
};

abstract class BaseSamSocket extends EventEmitter {
  protected hasStream = false;
  public socket: Socket;
  protected helloCompleted: Promise<void>;
  protected isHelloCompleted: boolean = false;
  protected negotiatedVersion: string | undefined;
  protected host: string;
  protected port: number;
  static type: string;
  private user?: string;
  private password?: string;
  private resolveHello?: () => void;
  private rejectHello?: (error: Error) => void;
  private readBuffer: Buffer = Buffer.alloc(0);
  private pendingLookups = new Map<string, Set<PendingLookup>>();
  private staleLookups = new Map<string, StaleLookupEntry>();
  private lookupCompletionWaiters = new Map<
    string,
    Array<{
      resolve: () => void;
      reject: (error: Error) => void;
      timer: NodeJS.Timeout;
    }>
  >();

  constructor(
    {
      host,
      port,
      user,
      password,
      tls,
    }: {
      host: string;
      port: number;
    } & SamConnectionOptions = {
      host: "localhost",
      port: 7656,
    },
  ) {
    super();
    validateAuthOptions(user, password);
    this.host = host;
    this.port = port;
    this.user = user;
    this.password = password;
    this.hasStream = false;
    this.socket = createSamSocket({ host, port, user, password, tls });
    this.helloCompleted = new Promise<void>((resolve, reject) => {
      this.resolveHello = resolve;
      this.rejectHello = reject;
    });
    // Avoid unhandled rejection when nobody is awaiting the handshake yet.
    void this.helloCompleted.catch(() => {});
    this.socket.on("data", (data) => {
      if (this.hasStream) {
        this.emit("data", data);
        return;
      }
      this.processIncoming(data);
    });
    this.socket.on("error", (err) => {
      this.failHello(err);
      if (this.listenerCount("error") > 0) {
        this.emit("error", err);
      }
    });
    this.socket.on("close", () => {
      this.failHello(
        new Error("SAM connection closed before handshake completed"),
      );
      this.rejectPendingLookupsOnClose(
        new Error("SAM connection closed during name lookup"),
      );
      this.emit("close");
    });
    if (!tls) {
      this.socket.connect({
        port,
        host,
      });
    }
    this.socket.once(tls ? "secureConnect" : "connect", () => {
      this.sendHello();
    });
  }

  private failHello(error: Error) {
    if (this.isHelloCompleted) return;
    this.isHelloCompleted = true;
    this.rejectHello?.(error);
  }

  private completeHello() {
    if (this.isHelloCompleted) return;
    this.isHelloCompleted = true;
    this.resolveHello?.();
  }

  protected emitError(error: Error) {
    if (this.listenerCount("error") > 0) {
      this.emit("error", error);
    }
  }

  private sendHello() {
    this.socket.write(
      Buffer.from(
        `${buildHelloLine(this.user, this.password)}\n`,
      ),
    );
  }

  private lookupCacheKey(name: string): string {
    return `${this.host}:${this.port}:${name}`;
  }

  public async performNameLookup(
    name: string,
    timeoutMs = 50_000,
    includeOptions = false,
  ): Promise<string | NameLookupResult> {
    if (typeof name !== "string" || name.length === 0) {
      throw new Error("Lookup name must be a non-empty string");
    }
    if (/[\s"\\]/.test(name)) {
      throw new Error("Lookup name must not contain whitespace or quotes");
    }
    if (!includeOptions && isBase64Destination(name)) {
      return name;
    }
    await this.helloCompleted;
    if (!includeOptions && name !== "ME") {
      const cacheKey = this.lookupCacheKey(name);
      const cached = cachedLookups.get(cacheKey);
      if (cached && cached.expiresAt > Date.now()) {
        return cached.value;
      }
      if (cached) cachedLookups.delete(cacheKey);
    }
    while (this.staleLookups.has(name)) {
      await this.waitForStaleLookup(name, timeoutMs);
      if (!includeOptions && name !== "ME") {
        const cached = cachedLookups.get(this.lookupCacheKey(name));
        if (cached && cached.expiresAt > Date.now()) {
          return cached.value;
        }
      }
    }
    while (true) {
      const existingPending = this.pendingLookups.get(name);
      if (!existingPending) break;
      if (
        Array.from(existingPending).some(
          (existing) => existing.includeOptions !== includeOptions,
        )
      ) {
        await this.waitForLookupCompletion(name, timeoutMs);
        if (!includeOptions && name !== "ME") {
          const cached = cachedLookups.get(this.lookupCacheKey(name));
          if (cached && cached.expiresAt > Date.now()) {
            return cached.value;
          }
        }
        continue;
      }
      break;
    }
    return new Promise((resolve, reject) => {
      const pending: PendingLookup = {
        resolve,
        reject,
        includeOptions,
        timer: setTimeout(() => {
          const wasLastWaiter = this.removePendingLookup(name, pending);
          if (wasLastWaiter) {
            this.addStaleLookup(name);
          }
          reject(new Error(`NAMING LOOKUP timed out for ${name}`));
        }, timeoutMs),
      };
      let pendingForName = this.pendingLookups.get(name);
      if (!pendingForName) {
        pendingForName = new Set();
        this.pendingLookups.set(name, pendingForName);
        pendingForName.add(pending);
        this.socket.write(
          `NAMING LOOKUP NAME=${name}${includeOptions ? " OPTIONS=true" : ""}\n`,
        );
      } else {
        if (
          Array.from(pendingForName).some(
            (existing) => existing.includeOptions !== includeOptions,
          )
        ) {
          clearTimeout(pending.timer);
          reject(
            new Error(
              `Conflicting lookup options already in progress for ${name}`,
            ),
          );
          return;
        }
        // The SAM protocol does not include a request ID in NAMING LOOKUP, so
        // share the single outstanding request for this name.
        pendingForName.add(pending);
      }
    });
  }

  private removePendingLookup(name: string, pending: PendingLookup): boolean {
    const pendingForName = this.pendingLookups.get(name);
    if (!pendingForName) return false;
    pendingForName.delete(pending);
    if (pendingForName.size === 0) {
      this.pendingLookups.delete(name);
      this.notifyLookupCompletion(name);
      return true;
    }
    return false;
  }

  private waitForLookupCompletion(
    name: string,
    timeoutMs: number,
  ): Promise<void> {
    return new Promise((resolve, reject) => {
      const waiters = this.lookupCompletionWaiters.get(name) ?? [];
      const waiter = {
        resolve,
        reject,
        timer: setTimeout(() => {
          const current = this.lookupCompletionWaiters.get(name);
          if (current) {
            const index = current.indexOf(waiter);
            if (index !== -1) current.splice(index, 1);
          }
          reject(new Error(`NAMING LOOKUP timed out for ${name}`));
        }, timeoutMs),
      };
      waiters.push(waiter);
      this.lookupCompletionWaiters.set(name, waiters);
    });
  }

  private notifyLookupCompletion(name: string) {
    const waiters = this.lookupCompletionWaiters.get(name);
    if (!waiters) return;
    this.lookupCompletionWaiters.delete(name);
    for (const waiter of waiters) {
      clearTimeout(waiter.timer);
      waiter.resolve();
    }
  }

  private rejectLookupCompletionWaiters(error: Error) {
    for (const waiters of this.lookupCompletionWaiters.values()) {
      for (const waiter of waiters) {
        clearTimeout(waiter.timer);
        waiter.reject(error);
      }
    }
    this.lookupCompletionWaiters.clear();
  }

  private addStaleLookup(name: string) {
    const existing = this.staleLookups.get(name);
    if (existing) {
      existing.count++;
    } else {
      this.staleLookups.set(name, { count: 1, waiters: [] });
    }
  }

  private waitForStaleLookup(name: string, timeoutMs: number): Promise<void> {
    return new Promise((resolve, reject) => {
      const entry = this.staleLookups.get(name);
      if (!entry) {
        resolve();
        return;
      }
      const waiter: StaleWaiter = {
        resolve,
        reject,
        timer: setTimeout(() => {
          const index = entry.waiters.indexOf(waiter);
          if (index !== -1) entry.waiters.splice(index, 1);
          reject(new Error(`NAMING LOOKUP timed out for ${name}`));
        }, timeoutMs),
      };
      entry.waiters.push(waiter);
    });
  }

  private rejectPendingLookupsOnClose(error: Error) {
    for (const pendingForName of this.pendingLookups.values()) {
      for (const pending of pendingForName) {
        clearTimeout(pending.timer);
        pending.reject(error);
      }
    }
    this.pendingLookups.clear();
    for (const entry of this.staleLookups.values()) {
      for (const waiter of entry.waiters) {
        clearTimeout(waiter.timer);
        waiter.reject(error);
      }
    }
    this.staleLookups.clear();
    this.rejectLookupCompletionWaiters(error);
  }

  private handleNamingReply(msg: {
    args: {
      RESULT: string;
      NAME?: string;
      VALUE?: string;
      MESSAGE?: string;
    };
  }) {
    const name = msg.args.NAME;
    let pendingForName: Set<PendingLookup> | undefined;
    let lookupKey = name;
    if (name) {
      const stale = this.staleLookups.get(name);
      if (stale) {
        stale.count--;
        if (stale.count <= 0) {
          this.staleLookups.delete(name);
          for (const waiter of stale.waiters) {
            clearTimeout(waiter.timer);
            waiter.resolve();
          }
        }
        return;
      }
      pendingForName = this.pendingLookups.get(name);
    } else if (this.pendingLookups.size === 1) {
      lookupKey = this.pendingLookups.keys().next().value;
      if (lookupKey) pendingForName = this.pendingLookups.get(lookupKey);
    }
    if (!pendingForName || !lookupKey) {
      if (msg.args.RESULT === "OK") {
        this.emit("nameLookupResult", msg.args.VALUE);
      } else {
        this.emitError(
          new Error(msg.args.MESSAGE ?? msg.args.RESULT ?? "LOOKUP_FAILED"),
        );
      }
      return;
    }
    this.pendingLookups.delete(lookupKey);
    this.notifyLookupCompletion(lookupKey);
    const lookupOptions: Record<string, string> = {};
    for (const [key, value] of Object.entries(
      msg.args as Record<string, string | undefined>,
    )) {
      if (key.startsWith("OPTION:") && value !== undefined) {
        lookupOptions[key.slice("OPTION:".length)] = value;
      }
    }
    for (const pending of pendingForName) {
      clearTimeout(pending.timer);
      if (msg.args.RESULT === "OK" && msg.args.VALUE !== undefined) {
        let value = msg.args.VALUE;
        if (value.length % 4 !== 0) {
          value = addBase64Padding(value);
        }
        if (!pending.includeOptions && lookupKey !== "ME") {
          cachedLookups.set(this.lookupCacheKey(lookupKey), {
            value,
            expiresAt: Date.now() + LOOKUP_CACHE_TTL_MS,
          });
        }
        if (pending.includeOptions) {
          pending.resolve({
            destination: value,
            options: lookupOptions,
          });
        } else {
          pending.resolve(value);
        }
      } else {
        pending.reject(
          new Error(msg.args.MESSAGE ?? msg.args.RESULT ?? "LOOKUP_FAILED"),
        );
      }
    }
    if (msg.args.RESULT === "OK") {
      this.emit("nameLookupResult", msg.args.VALUE);
    } else {
      this.emitError(
        new Error(msg.args.MESSAGE ?? msg.args.RESULT ?? "LOOKUP_FAILED"),
      );
    }
  }

  private processIncoming(data: Buffer) {
    this.readBuffer =
      this.readBuffer.length > 0
        ? Buffer.concat([this.readBuffer, data])
        : Buffer.from(data);
    while (true) {
      const newlineIndex = this.readBuffer.indexOf(0x0a);
      if (newlineIndex === -1) {
        return;
      }
      const line = this.readBuffer
        .subarray(0, newlineIndex)
        .toString("utf8")
        .replace(/\r$/, "");
      this.readBuffer = this.readBuffer.subarray(newlineIndex + 1);
      if (line.length > 0) {
        this.handleLine(line);
      }
      if (this.hasStream) {
        const remainder = this.readBuffer;
        this.readBuffer = Buffer.alloc(0);
        if (remainder.length > 0) {
          // Give callers a chance to attach their "data" listener after the
          // stream/connection event before delivering leftover bytes.
          setImmediate(() => {
            if (this.hasStream) {
              this.emit("data", remainder);
            }
          });
        }
        return;
      }
    }
  }

  protected handleLine(line: string) {
    if (line === "PONG" || line.startsWith("PONG ")) return;
    const msg = parseMessage(line);
    if (msg.type === SamReplies.REPLY_HELLO) {
      if (msg.args.RESULT === "OK") {
        this.negotiatedVersion = (msg.args as { VERSION?: string }).VERSION;
        this.completeHello();
      } else {
        this.failHello(
          new Error(
            `SAM HELLO failed: ${msg.args.RESULT}${
              msg.args.MESSAGE ? ` (${msg.args.MESSAGE})` : ""
            }`,
          ),
        );
        this.emitError(
          new Error(
            `SAM HELLO failed: ${msg.args.RESULT}${
              msg.args.MESSAGE ? ` (${msg.args.MESSAGE})` : ""
            }`,
          ),
        );
      }
    } else if (msg.type === SamReplies.REPLY_STREAM) {
      if (msg.args.RESULT === "OK") {
        this.hasStream = true;
        this.emit("stream");
      } else {
        const message =
          "MESSAGE" in msg.args && msg.args.MESSAGE
            ? ` (${msg.args.MESSAGE})`
            : "";
        this.emitError(
          new Error(
            `${SamReplies.REPLY_STREAM}: ${msg.args.RESULT}${message}`,
          ),
        );
      }
    } else if (msg.type === SamReplies.REPLY_SESSION) {
      if (msg.args.RESULT === "OK") {
        this.emit("session");
      } else {
        const message =
          "MESSAGE" in msg.args && msg.args.MESSAGE
            ? `: ${msg.args.MESSAGE}`
            : "";
        this.emit(
          "sessionError",
          new Error(`SESSION ERROR: ${msg.args.RESULT}${message}`),
        );
      }
    } else if (msg.type === SamReplies.REPLY_NAMING) {
      this.handleNamingReply(
        msg as Parameters<BaseSamSocket["handleNamingReply"]>[0],
      );
    } else if (msg.type === SamReplies.REPLY_QUIT) {
      if (msg.args.RESULT === "OK") {
        this.socket.destroy();
      }
    } else if (msg.type === SamReplies.PING) {
      // Handle PING messages if needed
      this.socket.write(
        `PONG${msg.args.REMAINDER ? ` ${msg.args.REMAINDER}` : ""}\n`,
      );
    } else {
      console.error("UNHANDLED SAM MESSAGE:", msg);
    }
  }

  // I dunno if we actually want to do this...
  destroy() {
    if (!this.socket.destroyed) {
      if (this.hasStream) {
        // STREAM CONNECT/ACCEPT sockets carry application data, not SAM
        // commands; destroy directly instead of writing QUIT into the stream.
        this.socket.destroy();
      } else {
        this.socket.end("QUIT\n");
      }
    }
    return this.socket;
  }
}

class ControlSocket extends BaseSamSocket {
  private primarySessionCreatedProm: Promise<void> | undefined;
  private privateKey: string;
  private sessionId: number;
  private primarySession: PrimarySession;
  private sessionOptions: Record<string, string>;
  private sessionTimeoutMs: number;
  private commandQueue: Promise<void> = Promise.resolve();
  private keepaliveTimer?: NodeJS.Timeout;
  static type = "CONTROL";
  constructor({
    host,
    port,
    sessionId,
    privateKey,
    primarySession,
    sessionOptions = {},
    timeoutMs = 5 * 60 * 1000,
    user,
    password,
    tls,
  }: {
    host: string;
    port: number;
    sessionId: number;
    privateKey: string;
    primarySession: PrimarySession;
    sessionOptions?: Record<string, string>;
    timeoutMs?: number;
  } & SamConnectionOptions) {
    super({ host, port, user, password, tls });
    this.sessionId = sessionId;
    this.privateKey = privateKey;
    this.primarySession = primarySession;
    this.sessionOptions = sessionOptions;
    this.sessionTimeoutMs = timeoutMs;
  }

  private enqueue<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.commandQueue.then(operation, operation);
    this.commandQueue = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  private async primarySessionCreated() {
    await this.helloCompleted;
    if (this.primarySessionCreatedProm) return this.primarySessionCreatedProm;
    if (
      this.negotiatedVersion &&
      !isVersionAtLeast(this.negotiatedVersion, 3, 3)
    ) {
      throw new Error(
        `SAM bridge version ${this.negotiatedVersion} does not support PRIMARY/MASTER sessions`,
      );
    }
    const creationPromise = new Promise<void>((resolve, reject) => {
      let timer: NodeJS.Timeout | undefined;
      const cleanup = () => {
        this.off("session", onSession);
        this.off("sessionError", onSessionError);
        this.off("error", onError);
        this.off("close", onClose);
        if (timer) clearTimeout(timer);
      };
      const onSession = () => {
        cleanup();
        resolve();
      };
      const onSessionError = (err: Error) => {
        cleanup();
        reject(err);
      };
      const onError = (err: Error) => {
        cleanup();
        reject(err);
      };
      const onClose = () => {
        cleanup();
        reject(
          new Error("SAM control connection closed during SESSION CREATE"),
        );
      };
      this.once("session", onSession);
      this.once("sessionError", onSessionError);
      this.once("error", onError);
      this.once("close", onClose);
      timer = setTimeout(() => {
        cleanup();
        reject(new Error("SESSION CREATE timed out"));
      }, this.sessionTimeoutMs);
      // MASTER is understood by both Java I2P and i2pd (PRIMARY is not
      // supported by i2pd as of 2.56).
      const sessionOptions: Record<string, string> = {
        "i2cp.leaseSetEncType": "4",
        "inbound.quantity": "2",
        "outbound.quantity": "2",
        ...this.sessionOptions,
      };
      const optionArgs = Object.entries(sessionOptions).map(([key, value]) => {
        const safeValue = /[\s"\\]/.test(value)
          ? `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`
          : value;
        return `${key}=${safeValue}`;
      });
      this.socket.write(
        [
          "SESSION CREATE",
          "STYLE=MASTER",
          `ID=${this.sessionId}`,
          `DESTINATION=${this.privateKey}`,
          ...optionArgs,
        ].join(" ") + "\n",
      );
    });
    this.primarySessionCreatedProm = creationPromise.catch((error) => {
      this.primarySessionCreatedProm = undefined;
      throw error;
    });
    return this.primarySessionCreatedProm;
  }

  public addSession(opts: {
    style: SessionType;
    /**
     * The ID of the session.
     */
    id: string;
    fromPort?: number;
    toPort?: number;
    protocol?: number;
    header?: boolean;
  }): Promise<Subsession> {
    return this.enqueue(async () => {
      const { style, id, fromPort, toPort, protocol, header } = opts;
      // I haven't been able to get any responses on port14, so let's listen for everything on 13
      // const fromPort = fPort === 13 ? 0 : fPort;
      await this.primarySessionCreated();
      let forwardSocket: BoundUdpSocket | undefined;
      if (style !== "STREAM") {
        forwardSocket = await bindUdpForwardSocket();
      }
      const listenUdpPort = forwardSocket ? forwardSocket.port : 0;
      return new Promise<Subsession>((resolve, reject) => {
        let timer: NodeJS.Timeout | undefined;
        const cleanupSocket = () => {
          if (!forwardSocket) return;
          forwardSocket.detachPendingListener();
          try {
            forwardSocket.socket.close();
          } catch {}
          forwardSocket = undefined;
        };
        const cleanup = () => {
          this.off("session", onSession);
          this.off("sessionError", onSessionError);
          this.off("error", onError);
          this.off("close", onClose);
          if (timer) clearTimeout(timer);
        };
        const fail = (err: Error) => {
          cleanup();
          cleanupSocket();
          reject(err);
        };
        const onSession = () => {
          cleanup();
          const bound = forwardSocket;
          forwardSocket = undefined;
          const opts = {
            host: this.host,
            port: style === "STREAM" ? this.port : this.primarySession.udpPort,
            id,
          };
          switch (style) {
            case "DATAGRAM":
              resolve(
                new RepliableDatagramSession({
                  ...opts,
                  listenUdpPort,
                  fromPort,
                  forwardSocket: bound,
                }),
              );
              break;
            case "RAW":
              resolve(
                new RawDatagramSession({
                  ...opts,
                  listenUdpPort,
                  fromPort,
                  forwardSocket: bound,
                  protocol,
                  header,
                }),
              );
              break;
            case "STREAM":
              resolve(
                new StreamSession({
                  ...opts,
                  fromPort,
                  ...this.primarySession.getConnectionOptions(),
                }),
              );
              break;
          }
        };
        const onSessionError = (err: Error) => {
          fail(err);
        };
        const onError = (err: Error) => {
          fail(err);
        };
        const onClose = () => {
          fail(
            new Error("SAM control connection closed during SESSION ADD"),
          );
        };
        this.once("session", onSession);
        this.once("sessionError", onSessionError);
        this.once("error", onError);
        this.once("close", onClose);
        timer = setTimeout(() => {
          fail(new Error("SESSION ADD timed out"));
        }, this.sessionTimeoutMs);
        const sessionArgs = ["SESSION ADD", `STYLE=${style}`, `ID=${id}`];
        if (fromPort) sessionArgs.push(`FROM_PORT=${fromPort}`);
        if (toPort) sessionArgs.push(`TO_PORT=${toPort}`);
        if (fromPort) sessionArgs.push(`LISTEN_PORT=${fromPort}`);
        if (style === "RAW") {
          if (protocol !== undefined) {
            sessionArgs.push(`PROTOCOL=${protocol}`);
          }
          if (header !== undefined) {
            sessionArgs.push(`HEADER=${header ? "true" : "false"}`);
          }
        }
        if (style !== "STREAM") {
          const localAddress = this.socket.localAddress;
          const forwardHost =
            localAddress && !localAddress.includes(":")
              ? localAddress
              : "127.0.0.1";
          sessionArgs.push(`HOST=${forwardHost}`);
          sessionArgs.push(`PORT=${listenUdpPort}`);
        }
        const sessionMessage = `${sessionArgs.join(" ")}\n`;
        this.socket.write(sessionMessage);
      });
    });
  }

  public removeSession(id: string): Promise<void> {
    return this.enqueue(async () => {
      return new Promise<void>((resolve, reject) => {
        let timer: NodeJS.Timeout | undefined;
        const cleanup = () => {
          this.off("session", onSession);
          this.off("sessionError", onSessionError);
          this.off("error", onError);
          this.off("close", onClose);
          if (timer) clearTimeout(timer);
        };
        const fail = (err: Error) => {
          cleanup();
          reject(err);
        };
        const onSession = () => {
          cleanup();
          resolve();
        };
        const onSessionError = (err: Error) => fail(err);
        const onError = (err: Error) => fail(err);
        const onClose = () =>
          fail(
            new Error("SAM control connection closed during SESSION REMOVE"),
          );
        this.once("session", onSession);
        this.once("sessionError", onSessionError);
        this.once("error", onError);
        this.once("close", onClose);
        timer = setTimeout(() => {
          fail(new Error("SESSION REMOVE timed out"));
        }, this.sessionTimeoutMs);
        this.socket.write(`SESSION REMOVE ID=${id}\n`);
      });
    });
  }

  public startKeepalive(intervalMs: number) {
    this.stopKeepalive();
    if (intervalMs <= 0) return;
    this.keepaliveTimer = setInterval(() => {
      if (!this.socket.destroyed) {
        this.socket.write(`PING ${Date.now()}\n`);
      }
    }, intervalMs);
    this.keepaliveTimer.unref?.();
    this.once("close", () => this.stopKeepalive());
  }

  public stopKeepalive() {
    if (this.keepaliveTimer) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = undefined;
    }
  }

  public close() {
    this.stopKeepalive();
    this.destroy();
  }
}

/**
 * Base class for SAM stream sockets (STREAM CONNECT / STREAM ACCEPT).
 * SAM has no TCP-style half-close: end() flushes writes and closes the SAM
 * connection; destroy() aborts it.
 */
abstract class SamStream extends Duplex {
  protected host: string;
  protected port: number;
  protected socket: Socket;
  protected helloCompleted: Promise<void>;
  protected isHelloCompleted = false;
  protected negotiatedVersion: string | undefined;
  protected streamReady = false;
  private resolveHello?: () => void;
  private rejectHello?: (error: Error) => void;
  private readBuffer: Buffer = Buffer.alloc(0);
  private pendingWrite:
    | {
        chunk: Buffer;
        callback: (error?: Error | null) => void;
      }
    | undefined;
  private streamEventEmitted = false;

  constructor({
    host,
    port,
    user,
    password,
    tls,
  }: {
    host: string;
    port: number;
  } & SamConnectionOptions) {
    super({
      allowHalfOpen: false,
      readableObjectMode: false,
      writableObjectMode: false,
    });
    this.host = host;
    this.port = port;
    this.helloCompleted = new Promise<void>((resolve, reject) => {
      this.resolveHello = resolve;
      this.rejectHello = reject;
    });
    void this.helloCompleted.catch(() => {});
    this.socket = createSamSocket({ host, port, user, password, tls });
    this.socket.on("data", (data) => this.handleSocketData(data));
    this.socket.on("error", (err) => this.handleSocketError(err));
    this.socket.on("end", () => this.handleSocketEnd());
    this.socket.on("close", () => this.handleSocketClose());
    if (tls) {
      this.socket.once("secureConnect", () => this.sendHello(user, password));
    } else {
      this.socket.once("connect", () => this.sendHello(user, password));
      this.socket.connect({ port, host });
    }
  }

  private sendHello(user?: string, password?: string) {
    if (this.destroyed) return;
    this.socket.write(`${buildHelloLine(user, password)}\n`);
  }

  private completeHello() {
    if (this.isHelloCompleted) return;
    this.isHelloCompleted = true;
    this.resolveHello?.();
  }

  private failHello(error: Error) {
    if (this.isHelloCompleted) return;
    this.isHelloCompleted = true;
    this.rejectHello?.(error);
  }

  protected abstract getPrematureCloseError(): Error;

  protected handleSocketError(error: Error) {
    this.failHello(error);
    if (!this.destroyed) this.destroy(error);
  }

  private handleSocketEnd() {
    if (this.streamReady && !this.destroyed) {
      this.push(null);
    }
  }

  private handleSocketClose() {
    if (this.destroyed) return;
    if (!this.streamReady) {
      const error = this.getPrematureCloseError();
      this.failHello(error);
      this.destroy(error);
      return;
    }
    this.push(null);
    this.destroy();
  }

  private handleSocketData(data: Buffer) {
    if (this.streamReady) {
      const ok = this.push(data);
      if (!ok) this.socket.pause();
      return;
    }
    this.readBuffer =
      this.readBuffer.length > 0
        ? Buffer.concat([this.readBuffer, data])
        : Buffer.from(data);
    while (true) {
      const newlineIndex = this.readBuffer.indexOf(0x0a);
      if (newlineIndex === -1) return;
      const line = this.readBuffer
        .subarray(0, newlineIndex)
        .toString("utf8")
        .replace(/\r$/, "");
      this.readBuffer = this.readBuffer.subarray(newlineIndex + 1);
      if (line.length > 0) {
        this.handleLine(line);
      }
      if (this.destroyed) return;
      if (this.streamReady) {
        const remainder = this.readBuffer;
        this.readBuffer = Buffer.alloc(0);
        if (remainder.length > 0) {
          const ok = this.push(remainder);
          if (!ok) this.socket.pause();
        }
        if (!this.streamEventEmitted) {
          this.streamEventEmitted = true;
          this.emit("stream");
        }
        const pending = this.pendingWrite;
        this.pendingWrite = undefined;
        if (pending) {
          this.writeToSocket(pending.chunk, pending.callback);
        }
        return;
      }
    }
  }

  protected markStreamReady() {
    this.streamReady = true;
  }

  protected handleLine(line: string) {
    let msg: ReturnType<typeof parseMessage>;
    try {
      msg = parseMessage(line);
    } catch (error) {
      this.destroy(error as Error);
      return;
    }
    if (msg.type === SamReplies.REPLY_HELLO) {
      if (msg.args.RESULT === "OK") {
        this.negotiatedVersion = (msg.args as { VERSION?: string }).VERSION;
        this.completeHello();
      } else {
        const message =
          "MESSAGE" in msg.args && msg.args.MESSAGE
            ? ` (${msg.args.MESSAGE})`
            : "";
        const error = new Error(
          `SAM HELLO failed: ${msg.args.RESULT}${message}`,
        );
        this.failHello(error);
        this.destroy(error);
      }
    } else if (msg.type === SamReplies.REPLY_STREAM) {
      if (msg.args.RESULT === "OK") {
        this.markStreamReady();
      } else {
        const message =
          "MESSAGE" in msg.args && msg.args.MESSAGE
            ? ` (${msg.args.MESSAGE})`
            : "";
        this.destroy(
          new Error(`${SamReplies.REPLY_STREAM}: ${msg.args.RESULT}${message}`),
        );
      }
    } else if (msg.type === SamReplies.PING) {
      if (!this.socket.destroyed) {
        this.socket.write(
          `PONG${msg.args.REMAINDER ? ` ${msg.args.REMAINDER}` : ""}\n`,
        );
      }
    }
  }

  private writeToSocket(
    chunk: Buffer,
    callback: (error?: Error | null) => void,
  ) {
    if (this.destroyed || this.socket.destroyed) {
      callback(new Error("SAM stream is closed"));
      return;
    }
    let finished = false;
    const finish = (error?: Error | null) => {
      if (finished) return;
      finished = true;
      this.socket.off("drain", onDrain);
      this.socket.off("close", onClose);
      this.socket.off("error", onError);
      callback(error ?? null);
    };
    const onDrain = () => finish();
    const onClose = () => finish(new Error("SAM stream closed during write"));
    const onError = (error: Error) => finish(error);
    let ok: boolean;
    try {
      ok = this.socket.write(chunk);
    } catch (error) {
      finish(error as Error);
      return;
    }
    if (ok) {
      finish();
      return;
    }
    this.socket.once("drain", onDrain);
    this.socket.once("close", onClose);
    this.socket.once("error", onError);
  }

  _read(_size: number) {
    if (this.streamReady) {
      this.socket.resume();
    }
  }

  _write(
    chunk: Buffer,
    encoding: BufferEncoding,
    callback: (error?: Error | null) => void,
  ) {
    if (this.destroyed) {
      callback(new Error("SAM stream is destroyed"));
      return;
    }
    const buffer = Buffer.isBuffer(chunk)
      ? chunk
      : Buffer.from(chunk, encoding);
    if (!this.streamReady) {
      if (this.pendingWrite) {
        callback(new Error("Concurrent SAM stream write before ready"));
        return;
      }
      this.pendingWrite = { chunk: buffer, callback };
      return;
    }
    this.writeToSocket(buffer, callback);
  }

  _final(callback: (error?: Error | null) => void) {
    if (!this.socket.destroyed) {
      this.socket.end();
    }
    callback();
  }

  _destroy(error: Error | null, callback: (error?: Error | null) => void) {
    if (!this.isHelloCompleted) {
      this.failHello(error ?? new Error("SAM stream destroyed"));
    }
    if (this.pendingWrite) {
      const pending = this.pendingWrite;
      this.pendingWrite = undefined;
      pending.callback(error ?? new Error("SAM stream destroyed"));
    }
    if (!this.socket.destroyed) {
      this.socket.destroy();
    }
    callback(error);
  }
}

export class StreamAcceptSocket extends SamStream {
  static type = "STREAM_ACCEPT";
  private destination: string = "";
  private expectingDestination = false;
  private fromPort: number;
  constructor({
    host,
    port,
    sessionId,
    fromPort,
    user,
    password,
    tls,
  }: {
    host: string;
    port: number;
    sessionId: string;
    fromPort?: number;
  } & SamConnectionOptions) {
    super({ host, port, user, password, tls });
    this.fromPort = fromPort || 0;
    this.helloCompleted
      .then(() => {
        if (!this.destroyed) {
          this.socket.write(`STREAM ACCEPT ID=${sessionId}\n`);
        }
      })
      .catch(() => {});
  }

  protected getPrematureCloseError() {
    return new Error("SAM connection closed before STREAM ACCEPT completed");
  }

  private handleDestinationLine(line: string) {
    const parts = line.trim().split(/\s+/);
    // The destination line is like "base64dest FROM_PORT=0 TO_PORT=0"
    const args: Record<string, string> = {};
    for (let i = 1; i < parts.length; i++) {
      const eqIndex = parts[i].indexOf("=");
      if (eqIndex === -1) continue;
      args[parts[i].slice(0, eqIndex)] = parts[i].slice(eqIndex + 1);
    }
    const hasToPort = args.TO_PORT !== undefined;
    const toPort = hasToPort
      ? parseInt(args.TO_PORT, 10)
      : this.fromPort || 0;
    if (
      this.fromPort !== 0 &&
      hasToPort &&
      toPort !== 0 &&
      toPort !== this.fromPort
    ) {
      this.expectingDestination = false;
      this.destroy();
      return;
    }
    this.destination = parts[0];
    this.expectingDestination = false;
    this.markStreamReady();
  }

  protected handleLine(line: string) {
    if (this.expectingDestination) {
      if (line.startsWith("STREAM STATUS")) {
        this.expectingDestination = false;
        super.handleLine(line);
        return;
      }
      this.handleDestinationLine(line);
      return;
    }
    let msg: ReturnType<typeof parseMessage>;
    try {
      msg = parseMessage(line);
    } catch (error) {
      this.destroy(error as Error);
      return;
    }
    if (msg.type === SamReplies.REPLY_STREAM && msg.args.RESULT === "OK") {
      this.expectingDestination = true;
      return;
    }
    super.handleLine(line);
  }

  getDestination(): string {
    return this.destination;
  }
}

export class StreamSocket extends SamStream {
  static type = "STREAM";
  constructor({
    host,
    port,
    fromPort,
    toPort,
    destination,
    sessionId,
    user,
    password,
    tls,
  }: {
    host: string;
    port: number;
    fromPort: number;
    toPort: number;
    destination: string;
    sessionId: string;
  } & SamConnectionOptions) {
    const normalizedDestination = normalizeDestination(destination);
    super({ host, port, user, password, tls });
    this.helloCompleted
      .then(() => {
        if (!this.destroyed) {
          this.socket.write(
            `STREAM CONNECT ID=${sessionId} DESTINATION=${normalizedDestination} FROM_PORT=${fromPort} TO_PORT=${toPort}\n`,
          );
        }
      })
      .catch(() => {});
  }

  protected getPrematureCloseError() {
    return new Error(
      "SAM stream connection closed before STREAM STATUS",
    );
  }
}

export type StreamEvent = StreamAcceptSocket;
type StreamSessionEvents = {
  stream: (stream: StreamEvent) => void;
};
export class StreamSession extends (EventEmitter as new () => TypedEmitter<StreamSessionEvents>) {
  private host: string;
  private port: number;
  public id: string;
  private accepting: boolean = false;
  private fromPort: number;
  private acceptingSockets = new Set<StreamAcceptSocket>();
  private connectionOptions: SamConnectionOptions;

  constructor({
    host,
    port,
    id,
    fromPort,
    user,
    password,
    tls,
  }: {
    host: string;
    port: number;
    id: string;
    fromPort?: number;
  } & SamConnectionOptions) {
    super();
    this.host = host;
    this.port = port;
    this.id = id;
    this.fromPort = fromPort || 0;
    this.connectionOptions = { user, password, tls };
    this.startAccepting();
  }

  /**
   * Continuously send STREAM ACCEPT to the SAM bridge and emit 'connection' when a new stream is accepted.
   */
  private startAccepting() {
    if (this.accepting) return;
    this.accepting = true;
    const acceptNext = () => {
      if (!this.accepting) return;
      // Only one pending accept at a time
      const acceptSocket = new StreamAcceptSocket({
        host: this.host,
        port: this.port,
        sessionId: this.id,
        fromPort: this.fromPort,
        ...this.connectionOptions,
      });
      this.acceptingSockets.add(acceptSocket);
      let settled = false;
      const retry = () => {
        if (settled) return;
        settled = true;
        this.acceptingSockets.delete(acceptSocket);
        try {
          acceptSocket.destroy();
        } catch {}
        if (this.accepting) {
          setTimeout(acceptNext, 1000);
        }
      };
      acceptSocket.once("stream", () => {
        if (settled) return;
        settled = true;
        this.acceptingSockets.delete(acceptSocket);
        this.emit("stream", acceptSocket);
        setImmediate(acceptNext);
      });
      acceptSocket.once("error", retry);
      acceptSocket.once("close", () => {
        if (!settled) retry();
      });
    };
    acceptNext();
  }

  public closeLocal() {
    this.closed = true;
    this.closeHandler = undefined;
    this.accepting = false;
    for (const socket of this.acceptingSockets) {
      try {
        socket.destroy();
      } catch {}
    }
    this.acceptingSockets.clear();
    this.removeAllListeners();
  }

  private closeHandler?: () => Promise<void> | void;
  private closed = false;

  public setCloseHandler(handler: () => Promise<void> | void) {
    this.closeHandler = handler;
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    const handler = this.closeHandler;
    this.closeHandler = undefined;
    try {
      if (handler) await handler();
    } finally {
      this.closeLocal();
    }
  }

  public createStream({
    destination,
    fromPort,
    toPort,
  }: {
    destination: string;
    fromPort: number;
    toPort: number;
  }): Promise<StreamSocket> {
    return new Promise((resolve, reject) => {
      let settled = false;
      const socket = new StreamSocket({
        host: this.host,
        port: this.port,
        fromPort,
        toPort,
        destination,
        sessionId: this.id,
        ...this.connectionOptions,
      });
      const cleanup = () => {
        socket.off("error", onError);
        socket.off("stream", onStream);
        socket.off("close", onClose);
      };
      const onError = (err: Error) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };
      const onStream = () => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(socket);
      };
      const onClose = () => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(
          new Error("SAM stream connection closed before STREAM STATUS"),
        );
      };
      socket.once("error", onError);
      socket.once("stream", onStream);
      socket.once("close", onClose);
    });
  }
}

export type BoundUdpSocket = {
  socket: dgram.Socket;
  port: number;
  pendingMessages: Buffer[];
  detachPendingListener: () => void;
};

async function bindUdpForwardSocket(): Promise<BoundUdpSocket> {
  const socket = dgram.createSocket("udp4");
  // Keep an error handler attached so bind/session-transition errors cannot
  // become uncaught EventEmitter errors.
  socket.on("error", () => {});
  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => {
      socket.off("listening", onListening);
      reject(err);
    };
    const onListening = () => {
      socket.off("error", onError);
      resolve();
    };
    socket.once("error", onError);
    socket.once("listening", onListening);
    socket.bind(0, "0.0.0.0");
  });
  const address = socket.address();
  if (typeof address === "string") {
    socket.close();
    throw new Error("Failed to determine UDP forwarding port");
  }
  const pendingMessages: Buffer[] = [];
  const onPending = (message: Buffer) => {
    pendingMessages.push(Buffer.from(message));
  };
  socket.on("message", onPending);
  return {
    socket,
    port: address.port,
    pendingMessages,
    detachPendingListener: () => socket.off("message", onPending),
  };
}

class DatagramServer {
  private server: dgram.Socket;
  private closed = false;
  constructor(
    port: number,
    subsession: Subsession,
    kind: "REPLIABLE" | "RAW" | "RAW_HEADER",
    expectedToPort?: number,
    boundSocket?: BoundUdpSocket,
  ) {
    const server = boundSocket ? boundSocket.socket : dgram.createSocket("udp4");
    this.server = server;
    if (boundSocket) {
      server.removeAllListeners("error");
    }
    server.on("error", (err) => {
      console.error(`Server error:\n${err.stack}`);
      server.close();
    });

    const queue: Buffer[] = [];
    let flushScheduled = false;
    const handleMessage = (msg: Buffer) => {
      if (kind === "RAW") {
        (subsession as RawDatagramSession).emit("rawDatagram", msg);
        return;
      }
      if (kind === "RAW_HEADER") {
        const firstLineBreak = msg.indexOf(0x0a);
        if (firstLineBreak === -1) return;
        const header = msg
          .subarray(0, firstLineBreak)
          .toString("utf8")
          .replace(/\r$/, "");
        const args: Record<string, string> = {};
        for (const token of header.trim().split(/\s+/)) {
          const eqIndex = token.indexOf("=");
          if (eqIndex === -1) continue;
          args[token.slice(0, eqIndex)] = token.slice(eqIndex + 1);
        }
        const payload = msg.subarray(firstLineBreak + 1);
        (subsession as RawDatagramSession).emit("rawDatagramHeader", {
          payload,
          fromPort: parseInt(args.FROM_PORT ?? "0", 10),
          toPort: parseInt(args.TO_PORT ?? "0", 10),
          protocol: parseInt(args.PROTOCOL ?? "18", 10),
        });
        return;
      }
      const firstLineBreak = msg.indexOf(0x0a);
      if (firstLineBreak === -1) {
        return;
      }
      const header = msg
        .subarray(0, firstLineBreak)
        .toString("utf8")
        .replace(/\r$/, "");
      const [destination, ...rest] = header.trim().split(/\s+/);
      const args: Record<string, string> = {};
      for (const token of rest) {
        const eqIndex = token.indexOf("=");
        if (eqIndex === -1) continue;
        args[token.slice(0, eqIndex)] = token.slice(eqIndex + 1);
      }
      const payload = msg.subarray(firstLineBreak + 1);
      const hasToPort = args.TO_PORT !== undefined;
      const toPort = hasToPort
        ? parseInt(args.TO_PORT, 10)
        : (expectedToPort ?? 0);
      const fromPort =
        args.FROM_PORT !== undefined ? parseInt(args.FROM_PORT, 10) : 0;
      if (
        expectedToPort === undefined ||
        !hasToPort ||
        toPort === expectedToPort
      ) {
        (subsession as RepliableDatagramSession).emit("repliableDatagram", {
          destination,
          fromPort,
          toPort,
          payload,
        });
      }
    };
    const flush = () => {
      flushScheduled = false;
      while (!this.closed && queue.length > 0) {
        handleMessage(queue.shift()!);
      }
    };
    const enqueue = (msg: Buffer) => {
      if (this.closed) return;
      queue.push(msg);
      if (!flushScheduled) {
        flushScheduled = true;
        setImmediate(flush);
      }
    };

    server.on("message", enqueue);
    if (boundSocket) {
      boundSocket.detachPendingListener();
      for (const message of boundSocket.pendingMessages) {
        enqueue(message);
      }
    } else {
      server.bind(port); // The port number to listen on
    }
  }

  public close() {
    this.closed = true;
    try {
      this.server.close();
    } catch {}
  }
}
export type RawDatagramEvent = Buffer;
export type RawDatagramHeaderEvent = {
  payload: Buffer;
  fromPort: number;
  toPort: number;
  protocol: number;
};
type RawDGEvents = {
  rawDatagram: (payload: RawDatagramEvent) => void;
  rawDatagramHeader: (event: RawDatagramHeaderEvent) => void;
};
export class RawDatagramSession extends (EventEmitter as new () => TypedEmitter<RawDGEvents>) {
  public id: string;
  private socket: dgram.Socket;
  private host: string;
  private port: number;
  private protocol: number;
  private header: boolean;
  private datagramServer: DatagramServer;
  constructor({
    host,
    port,
    id,
    listenUdpPort,
    fromPort,
    forwardSocket,
    protocol,
    header,
  }: {
    host: string;
    port: number;
    id: string;
    listenUdpPort: number;
    fromPort?: number;
    forwardSocket?: BoundUdpSocket;
    protocol?: number;
    header?: boolean;
  }) {
    super();
    this.id = id;
    this.protocol = protocol ?? 18;
    this.header = header === true;
    this.socket = dgram.createSocket("udp4");
    this.socket.on("error", (err) => {
      console.error("SAM UDP socket error:", err);
    });
    this.port = port;
    this.host = host;
    this.datagramServer = new DatagramServer(
      listenUdpPort,
      this,
      this.header ? "RAW_HEADER" : "RAW",
      undefined,
      forwardSocket,
    );
  }

  public closeLocal() {
    this.closed = true;
    this.closeHandler = undefined;
    this.datagramServer.close();
    try {
      this.socket.close();
    } catch {}
    this.removeAllListeners();
  }

  private closeHandler?: () => Promise<void> | void;
  private closed = false;

  public setCloseHandler(handler: () => Promise<void> | void) {
    this.closeHandler = handler;
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    const handler = this.closeHandler;
    this.closeHandler = undefined;
    try {
      if (handler) await handler();
    } finally {
      this.closeLocal();
    }
  }
  sendRawDatagram(
    destination: string,
    fromPort: number,
    destinationPort: number,
    payload: Buffer,
    options?: DatagramSendOptions,
  ) {
    const normalizedDestination = normalizeDestination(destination);

    // Build header as plain string first
    const protocolOption =
      options?.protocol === undefined && this.protocol !== 18
        ? ` PROTOCOL=${this.protocol}`
        : "";
    const optionString = buildDatagramOptionString(options, true);
    const headerStr = `3.0 ${this.id} ${normalizedDestination} FROM_PORT=${fromPort} TO_PORT=${destinationPort}${protocolOption}${optionString}\n`;
    const header = Buffer.from(headerStr);
    const message = Buffer.concat([header, payload]);
    this.socket.send(message, this.port, this.host);
  }
}

export type RepliableDatagramEvent = {
  destination: string;
  fromPort: number;
  toPort: number;
  payload: Buffer;
};
type RepliableDBEvents = {
  repliableDatagram: (obj: RepliableDatagramEvent) => void;
};
export class RepliableDatagramSession extends (EventEmitter as new () => TypedEmitter<RepliableDBEvents>) {
  public id: string;
  private socket: dgram.Socket;
  private host: string;
  private port: number;
  private fromPort: number;
  private datagramServer: DatagramServer;
  constructor({
    host,
    port,
    id,
    listenUdpPort,
    fromPort,
    forwardSocket,
  }: {
    host: string;
    port: number;
    id: string;
    listenUdpPort: number;
    fromPort?: number;
    forwardSocket?: BoundUdpSocket;
  }) {
    super();
    this.id = id;
    this.fromPort = fromPort || 0;
    this.socket = dgram.createSocket("udp4");
    this.socket.on("error", (err) => {
      console.error("SAM UDP socket error:", err);
    });
    this.port = port;
    this.host = host;
    this.datagramServer = new DatagramServer(
      listenUdpPort,
      this,
      "REPLIABLE",
      this.fromPort || undefined,
      forwardSocket,
    );
  }

  public closeLocal() {
    this.closed = true;
    this.closeHandler = undefined;
    this.datagramServer.close();
    try {
      this.socket.close();
    } catch {}
    this.removeAllListeners();
  }

  private closeHandler?: () => Promise<void> | void;
  private closed = false;

  public setCloseHandler(handler: () => Promise<void> | void) {
    this.closeHandler = handler;
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    const handler = this.closeHandler;
    this.closeHandler = undefined;
    try {
      if (handler) await handler();
    } finally {
      this.closeLocal();
    }
  }

  public async sendRepliableDatagram(
    destination: string,
    sourcePort: number,
    destinationPort: number,
    payload: Buffer,
    options?: DatagramSendOptions,
  ) {
    const normalizedDestination = normalizeDestination(destination);
    const optionString = buildDatagramOptionString(options, false);

    // Build header as plain string first
    const headerStr = `3.0 ${this.id} ${normalizedDestination} FROM_PORT=${sourcePort} TO_PORT=${destinationPort}${optionString}\n`;

    const header = Buffer.from(headerStr);
    const message = Buffer.concat([header, payload]);

    this.socket.send(message, this.port, this.host);
  }
}

const SessionMap = {
  STREAM: StreamSession,
  DATAGRAM: RepliableDatagramSession,
  RAW: RawDatagramSession,
};

type Subsession = StreamSession | RepliableDatagramSession | RawDatagramSession;

export class PrimarySession {
  private subsessionMap = new Map<string, Promise<Subsession>>();
  private subsessions = new Set<Subsession>();
  private usedListenPorts = new Map<SessionType, Set<number>>();
  private controlSocket: ControlSocket;
  private sessionId: number;
  private closed = false;
  private connectionOptions: SamConnectionOptions;
  public udpPort: number;

  constructor({
    host,
    tcpPort,
    udpPort,
    privateKey,
    options,
    timeoutMs,
    user,
    password,
    tls,
    keepaliveMs,
  }: {
    host: string;
    tcpPort: number;
    udpPort: number;
    privateKey: string;
    options?: Record<string, string>;
    timeoutMs?: number;
    keepaliveMs?: number;
  } & SamConnectionOptions) {
    this.sessionId = randomBytes(4).readUInt32BE(0);
    this.udpPort = udpPort;
    this.connectionOptions = { user, password, tls };
    if (options) {
      for (const key of Object.keys(options)) {
        if (!key || /[\s"\\=]/.test(key)) {
          throw new Error(`Invalid SAM session option key: ${key}`);
        }
      }
    }
    this.controlSocket = new ControlSocket({
      host,
      port: tcpPort,
      sessionId: this.sessionId,
      privateKey,
      primarySession: this,
      sessionOptions: options,
      timeoutMs,
      user,
      password,
      tls,
    });
    if (keepaliveMs !== undefined && keepaliveMs > 0) {
      this.controlSocket.startKeepalive(keepaliveMs);
    }
  }

  public async getOrCreateSubsession<T extends SessionType>(
    applicationName: string,
    type: T,
    fromPort?: number,
    options: SubsessionOptions = {},
  ): Promise<InstanceType<(typeof SessionMap)[T]>> {
    if (
      typeof applicationName !== "string" ||
      applicationName.length === 0 ||
      /[\s"\\]/.test(applicationName)
    ) {
      throw new Error(
        "Invalid subsession application name: must not be empty or contain whitespace or quotes",
      );
    }
    if (this.closed) {
      throw new Error("PrimarySession is closed");
    }
    const requestedPort = fromPort ?? 0;
    const { toPort, protocol, header } = options;
    if (type === "RAW" && protocol !== undefined) {
      if (
        !Number.isInteger(protocol) ||
        protocol < 0 ||
        protocol > 255 ||
        [6, 17, 19, 20].includes(protocol)
      ) {
        throw new Error(`Invalid RAW protocol value: ${protocol}`);
      }
    }
    const optionKey = [
      toPort ?? 0,
      protocol ?? 18,
      header ? 1 : 0,
    ].join(":");
    const cacheKey = `${applicationName}:${type}:${requestedPort}:${optionKey}`;
    const existingSubsession = this.subsessionMap.get(cacheKey);
    if (existingSubsession) {
      return existingSubsession as Promise<
        InstanceType<(typeof SessionMap)[T]>
      >;
    }
    let effectiveFromPort = fromPort;
    let allocatedPort = requestedPort;
    let usedPortsForStyle = this.usedListenPorts.get(type);
    if (!usedPortsForStyle) {
      usedPortsForStyle = new Set<number>();
      this.usedListenPorts.set(type, usedPortsForStyle);
    }
    if (requestedPort === 0 && usedPortsForStyle.has(0)) {
      let candidate = 60000;
      while (
        (usedPortsForStyle.has(candidate) || candidate === 65534) &&
        candidate <= 65534
      ) {
        candidate++;
      }
      if (candidate > 65534) {
        throw new Error("No available default listen ports");
      }
      effectiveFromPort = candidate;
      allocatedPort = candidate;
    }
    if (requestedPort !== 0) {
      allocatedPort = requestedPort;
    }
    usedPortsForStyle.add(allocatedPort);
    const optionIdParts: string[] = [];
    if (toPort !== undefined) optionIdParts.push(`t${toPort}`);
    if (protocol !== undefined) optionIdParts.push(`p${protocol}`);
    if (header !== undefined) optionIdParts.push(`h${header ? 1 : 0}`);
    const baseId =
      allocatedPort === 0
        ? `${applicationName}-${type}-${this.sessionId}`
        : `${applicationName}-${type}-${this.sessionId}-${allocatedPort}`;
    const id =
      optionIdParts.length > 0
        ? `${baseId}-${optionIdParts.join("-")}`
        : baseId;
    let subsessionPromise = this.controlSocket
      .addSession({
        style: type as SessionType,
        id,
        fromPort: effectiveFromPort,
        toPort,
        protocol,
        header,
      })
      .then((subsession) => {
        if (this.closed) {
          subsession.closeLocal();
          throw new Error("PrimarySession is closed");
        }
        this.subsessions.add(subsession);
        subsession.setCloseHandler(async () => {
          try {
            await this.controlSocket.removeSession(id);
          } finally {
            this.subsessionMap.delete(cacheKey);
            this.usedListenPorts.get(type)?.delete(allocatedPort);
            this.subsessions.delete(subsession);
          }
        });
        return subsession;
      })
      .catch((error) => {
        this.subsessionMap.delete(cacheKey);
        this.usedListenPorts.get(type)?.delete(allocatedPort);
        throw error;
      });
    this.subsessionMap.set(cacheKey, subsessionPromise);
    return subsessionPromise as Promise<InstanceType<(typeof SessionMap)[T]>>;
  }

  public nameLookup(
    name: string,
    options: { options: true; timeoutMs?: number },
  ): Promise<NameLookupResult>;
  public nameLookup(
    name: string,
    timeoutOrOptions?:
      | number
      | { options?: false; timeoutMs?: number },
  ): Promise<string>;
  public async nameLookup(
    name: string,
    timeoutOrOptions?: number | NameLookupOptions,
  ): Promise<string | NameLookupResult> {
    let timeoutMs: number | undefined;
    let includeOptions = false;
    if (typeof timeoutOrOptions === "number") {
      timeoutMs = timeoutOrOptions;
    } else if (timeoutOrOptions) {
      timeoutMs = timeoutOrOptions.timeoutMs;
      includeOptions = timeoutOrOptions.options === true;
    }
    return this.controlSocket.performNameLookup(
      name,
      timeoutMs,
      includeOptions,
    );
  }

  public getConnectionOptions(): SamConnectionOptions {
    return this.connectionOptions;
  }

  public close() {
    if (this.closed) return;
    this.closed = true;
    for (const subsession of this.subsessions) {
      subsession.closeLocal();
    }
    this.subsessions.clear();
    for (const pending of this.subsessionMap.values()) {
      void pending.then(
        (subsession) => subsession.closeLocal(),
        () => {},
      );
    }
    this.subsessionMap.clear();
    this.usedListenPorts.clear();
    this.controlSocket.close();
  }
}
/**
 * Generate a new I2P destination via SAM bridge.
 * Creates a temporary connection to generate keys and immediately closes it.
 */
export const generateDestination = async (
  options: {
    host?: string;
    port?: number;
    timeoutMs?: number;
  } & SamConnectionOptions = {},
): Promise<DestinationConfig> => {
  const {
    host = "127.0.0.1",
    port = 7656,
    timeoutMs = 10_000,
    user,
    password,
    tls,
  } = options;
  if (
    (user === undefined && password !== undefined) ||
    (user !== undefined && password === undefined)
  ) {
    throw new Error("SAM USER and PASSWORD must both be provided");
  }

  return new Promise((resolve, reject) => {
    const socket: Socket = tls
      ? tlsConnect({
          host,
          port,
          ...(typeof tls === "object" ? tls : {}),
        })
      : new Socket();
    let done = false;
    let timer: NodeJS.Timeout | undefined;

    const finish = (error?: Error, result?: DestinationConfig) => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      socket.removeAllListeners();
      socket.destroy();
      if (error) reject(error);
      else resolve(result!);
    };

    timer = setTimeout(() => {
      finish(
        new Error(
          `Timed out generating destination after ${timeoutMs}ms`,
        ),
      );
    }, timeoutMs);

    socket.on("error", (err) => finish(err));

    socket.on("close", () => {
      if (!done) {
        finish(
          new Error("Connection closed before destination was generated"),
        );
      }
    });

    const lineStream = socket.pipe(split2());
    lineStream.on("error", (err: Error) => finish(err));
    lineStream.on("data", (data: Buffer) => {
      if (done) return;
      try {
        const message = data.toString().trim();
        if (!message) return;
        const msg = parseMessage(message);
        if (msg.type === SamReplies.REPLY_HELLO) {
          if (msg.args.RESULT === "OK") {
            const version = (msg.args as { VERSION?: string }).VERSION;
            if (version && !isVersionAtLeast(version, 3, 1)) {
              finish(
                new Error(
                  `SAM bridge version ${version} does not support SIGNATURE_TYPE`,
                ),
              );
              return;
            }
            socket.write("DEST GENERATE SIGNATURE_TYPE=7\n");
          } else {
            finish(
              new Error(
                `SAM handshake failed: ${msg.args.RESULT}${
                  msg.args.MESSAGE ? ` (${msg.args.MESSAGE})` : ""
                }`,
              ),
            );
          }
        } else if (msg.type === SamReplies.REPLY_DESTINATION) {
          const args = msg.args as {
            PUB?: string;
            PRIV?: string;
            RESULT?: string;
            MESSAGE?: string;
          };
          if (args.RESULT && args.RESULT !== "OK") {
            finish(
              new Error(
                `DEST GENERATE failed: ${args.RESULT}${
                  args.MESSAGE ? ` (${args.MESSAGE})` : ""
                }`,
              ),
            );
            return;
          }
          if (!args.PUB || !args.PRIV) {
            finish(
              new Error(`Failed to parse destination reply: ${message}`),
            );
            return;
          }
          const publicKey = args.PUB;
          const privateKey = args.PRIV;
          const signingPrivateKey = extractSigningPrivateKey(
            publicKey,
            privateKey,
          );
          const address = `${b64stringToB32String(publicKey)}.b32.i2p`;
          finish(undefined, {
            address,
            public: publicKey,
            private: privateKey,
            signingPrivateKey,
          });
        } else if (
          "RESULT" in msg.args &&
          (msg.args as { RESULT?: string }).RESULT !== "OK"
        ) {
          finish(new Error(`Unexpected SAM reply: ${message}`));
        }
      } catch (error) {
        finish(error as Error);
      }
    });

    if (tls) {
      socket.once("secureConnect", () => {
        let hello = "HELLO VERSION MIN=3.1 MAX=3.3";
        if (user !== undefined && password !== undefined) {
          hello += ` USER="${escapeSamValue(user)}" PASSWORD="${escapeSamValue(password)}"`;
        }
        socket.write(`${hello}\n`);
      });
    } else {
      socket.connect(port, host, () => {
        let hello = "HELLO VERSION MIN=3.1 MAX=3.3";
        if (user !== undefined && password !== undefined) {
          hello += ` USER="${escapeSamValue(user)}" PASSWORD="${escapeSamValue(password)}"`;
        }
        socket.write(`${hello}\n`);
      });
    }
  });
};
