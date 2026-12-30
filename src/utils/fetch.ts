import { PrimarySession } from "../clients/sam/sam.js";
import { HTTPParser } from "http-parser-js";

const chunkArr = <T>(arr: T[], chunkSize: number) => {
  const chunks = [];
  for (let i = 0; i < arr.length; i += chunkSize) {
    chunks.push(arr.slice(i, i + chunkSize));
  }
  return chunks;
};

export const createFetch = async (opts: {
  session: PrimarySession;
}): Promise<typeof fetch> => {
  const fetchStreamSession = await opts.session.getOrCreateSubsession(
    "i2p-fetch",
    "STREAM",
    0,
  );
  const i2pFetch: typeof fetch = async (
    input: string | URL | Request,
    init?: RequestInit,
  ) => {
    let parsed: URL;
    if (input instanceof Request) {
      parsed = new URL(input.url);
    } else {
      parsed = input instanceof URL ? input : new URL(input.toString());
    }
    const method =
      init?.method || (input instanceof Request ? input.method : "GET");
    const hostHeader = parsed.port
      ? `${parsed.hostname}:${parsed.port}`
      : parsed.hostname;
    const content =
      [
        `${method} ${parsed.pathname}${parsed.search} HTTP/1.1`,
        `Host: ${hostHeader}`,
        "Connection: close",
      ].join("\r\n") + "\r\n\r\n";
    return new Promise<Response>((resolve, reject) => {
      let settled = false;
      const fail = (error: Error) => {
        if (settled) return;
        settled = true;
        reject(error);
      };
      (async () => {
        try {
          const stream = await fetchStreamSession.createStream({
            destination: parsed.hostname,
            toPort: parsed.port ? parseInt(parsed.port, 10) : 80,
            fromPort: 0,
          });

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
            settled = true;
            stream.destroy();
            resolve(
              new Response(Buffer.concat(bodyChunks), {
                status: statusCode,
                statusText: statusMessage,
                headers: new Headers(headers),
              }),
            );
          };

          const finishOnClose = () => {
            if (settled || complete) return;
            try {
              const finishResult = parser.finish();
              if (!complete) {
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

          stream.on("data", (data: Buffer) => {
            if (settled) return;
            try {
              parser.execute(data);
            } catch (error) {
              fail(error as Error);
            }
          });
          stream.on("error", (error: Error) => fail(error));
          stream.on("close", finishOnClose);
          stream.write(Buffer.from(content));
        } catch (error) {
          const e = error as Error;
          if (e.message && e.message.includes("CANT_REACH_PEER")) {
            if (!settled) {
              settled = true;
              resolve(
                new Response(null, {
                  status: 404,
                }),
              );
            }
          } else if (e.message && e.message.includes("TIMEOUT")) {
            if (!settled) {
              settled = true;
              resolve(
                new Response(null, {
                  status: 408,
                }),
              );
            }
          } else {
            fail(e);
          }
        }
      })();
    });
  };
  return i2pFetch;
};
