import { PrimarySession } from "../clients/sam/sam.js";
import { HTTPParser } from "http-parser-js";

const chunkArr = <T>(arr: T[], chunkSize: number) => {
  const chunks = [];
  for (let i = 0; i < arr.length; i += chunkSize) {
    chunks.push(arr.slice(i, i + chunkSize));
  }
  return chunks;
};

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export const createFetch = async (opts: {
  session: PrimarySession;
  timeoutMs?: number;
  maxRedirects?: number;
}): Promise<typeof fetch> => {
  const { session, timeoutMs = 60_000, maxRedirects = 10 } = opts;
  const fetchStreamSession = await session.getOrCreateSubsession(
    "i2p-fetch",
    "STREAM",
    65534,
  );

  const performRequest = async (
    url: URL,
    method: string,
    requestHeaders: Headers,
    bodyBuffer: Buffer | undefined,
    signal: AbortSignal | null | undefined,
  ): Promise<Response> => {
    if (url.protocol !== "http:") {
      throw new Error(
        `Unsupported protocol ${url.protocol}; HTTPS/TLS is not supported over I2P streams`,
      );
    }
    const hostHeader = url.port
      ? `${url.hostname}:${url.port}`
      : url.hostname;
    const headersForRequest = new Headers(requestHeaders);
    const normalizedHeaders = new Map<string, string>();
    headersForRequest.forEach((value, key) => {
      normalizedHeaders.set(key.toLowerCase(), value);
    });
    const headerLines: string[] = [];
    if (!normalizedHeaders.has("host")) {
      headerLines.push(`Host: ${hostHeader}`);
    }
    if (!normalizedHeaders.has("connection")) {
      headerLines.push("Connection: close");
    }
    if (bodyBuffer && !normalizedHeaders.has("content-length")) {
      headerLines.push(`Content-Length: ${bodyBuffer.byteLength}`);
    }
    for (const [key, value] of normalizedHeaders) {
      headerLines.push(`${key}: ${value}`);
    }
    const head =
      [
        `${method} ${url.pathname}${url.search} HTTP/1.1`,
        ...headerLines,
      ].join("\r\n") + "\r\n\r\n";
    const content = bodyBuffer
      ? Buffer.concat([Buffer.from(head), bodyBuffer])
      : Buffer.from(head);

    return new Promise<Response>((resolve, reject) => {
      let settled = false;
      let stream:
        | Awaited<ReturnType<typeof fetchStreamSession.createStream>>
        | undefined;
      let timer: NodeJS.Timeout | undefined;
      const cleanup = () => {
        if (timer) clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
      };
      const fail = (error: Error) => {
        if (settled) return;
        settled = true;
        cleanup();
        if (stream) {
          try {
            stream.destroy();
          } catch {}
        }
        reject(error);
      };
      const succeed = (response: Response) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(response);
      };
      const onAbort = () => {
        const reason = signal?.reason;
        fail(
          reason instanceof Error ? reason : new Error("Request aborted"),
        );
      };
      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort);
      }
      timer = setTimeout(() => {
        fail(new Error(`Request timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      (async () => {
        try {
          const currentStream = await fetchStreamSession.createStream({
            destination: url.hostname,
            toPort: url.port ? parseInt(url.port, 10) : 80,
            fromPort: 0,
          });
          stream = currentStream;
          if (settled) {
            currentStream.destroy();
            return;
          }

          const parser = new HTTPParser(HTTPParser.RESPONSE);
          let statusCode = 0;
          let statusMessage = "";
          let headers: [string, string][] = [];
          const bodyChunks: Buffer[] = [];
          let complete = false;

          parser[HTTPParser.kOnHeadersComplete] = function (res) {
            statusCode = res.statusCode;
            statusMessage = res.statusMessage;
            headers = chunkArr(res.headers, 2) as [string, string][];
          };

          parser[HTTPParser.kOnBody] = function (chunk, offset, length) {
            bodyChunks.push(chunk.slice(offset, offset + length));
          };

          parser[HTTPParser.kOnMessageComplete] = function () {
            if (settled) return;
            complete = true;
            const response = new Response(Buffer.concat(bodyChunks), {
              status: statusCode,
              statusText: statusMessage,
              headers: new Headers(headers),
            });
            succeed(response);
            currentStream.destroy();
          };

          const finishOnClose = () => {
            if (settled || complete) return;
            try {
              const finishResult = parser.finish();
              if (!complete && !settled) {
                fail(
                  finishResult instanceof Error
                    ? finishResult
                    : new Error("Stream ended before HTTP response completed"),
                );
              }
            } catch (error) {
              fail(error as Error);
            }
          };

          currentStream.on("data", (data: Buffer) => {
            if (settled) return;
            try {
              parser.execute(data);
            } catch (error) {
              fail(error as Error);
            }
          });
          currentStream.on("error", (error: Error) => fail(error));
          currentStream.on("close", finishOnClose);
          await new Promise<void>((resolveWrite, rejectWrite) => {
            let writeDone = false;
            const onWriteError = (error: Error) => {
              if (writeDone) return;
              writeDone = true;
              currentStream.off("error", onWriteError);
              rejectWrite(error);
            };
            currentStream.once("error", onWriteError);
            currentStream.write(content, (error?: Error | null) => {
              if (writeDone) return;
              writeDone = true;
              currentStream.off("error", onWriteError);
              if (error) rejectWrite(error);
              else resolveWrite();
            });
          });
        } catch (error) {
          fail(error as Error);
        }
      })();
    });
  };

  const i2pFetch: typeof fetch = async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const requestInput = input instanceof Request ? input : undefined;
    const parsedUrl = new URL(
      requestInput ? requestInput.url : input.toString(),
    );
    let method = (
      init?.method || (requestInput ? requestInput.method : "GET")
    ).toUpperCase();
    const headers = new Headers(
      init?.headers ?? (requestInput ? requestInput.headers : undefined),
    );
    const bodyInit =
      init?.body ??
      (requestInput && requestInput.body !== null
        ? requestInput.body
        : undefined);
    let bodyBuffer: Buffer | undefined;
    if (bodyInit !== undefined && bodyInit !== null) {
      if (method === "GET" || method === "HEAD") {
        throw new TypeError(
          `Request with ${method} method cannot have a body`,
        );
      }
      const responseBody = new Response(
        bodyInit as ConstructorParameters<typeof Response>[0],
      );
      bodyBuffer = Buffer.from(await responseBody.arrayBuffer());
      const contentType = responseBody.headers.get("content-type");
      if (contentType && !headers.has("content-type")) {
        headers.set("content-type", contentType);
      }
    }
    const signal = init?.signal;

    let currentUrl = parsedUrl;
    for (let redirectCount = 0; ; redirectCount++) {
      const response = await performRequest(
        currentUrl,
        method,
        headers,
        bodyBuffer,
        signal,
      );
      const location = response.headers.get("location");
      if (location && REDIRECT_STATUSES.has(response.status)) {
        if (redirectCount >= maxRedirects) {
          throw new Error("Too many redirects");
        }
        const nextUrl = new URL(location, currentUrl);
        if (
          response.status === 303 ||
          ((response.status === 301 || response.status === 302) &&
            method === "POST")
        ) {
          method = "GET";
          bodyBuffer = undefined;
          headers.delete("content-length");
          headers.delete("content-type");
        }
        currentUrl = nextUrl;
        continue;
      }
      return response;
    }
  };
  return i2pFetch;
};
