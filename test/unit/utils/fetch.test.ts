import { afterEach, describe, expect, it } from "vitest";
import { PrimarySession } from "../../../src/clients/sam/sam";
import { createFetch } from "../../../src/utils/fetch";
import { FakeSamServer } from "../../helpers/fake-sam-server";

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

describe("createFetch with fake SAM server", () => {
  let server: FakeSamServer | undefined;
  let sessions: PrimarySession[] = [];

  const setup = async () => {
    server = await FakeSamServer.start();
    const primary = new PrimarySession({
      host: server.host,
      tcpPort: server.port,
      udpPort: server.udpPort,
      publicKey: "public",
      privateKey: "private",
    });
    sessions.push(primary);
    const fetchFn = await createFetch({ session: primary });
    return { sam: server, fetchFn };
  };

  afterEach(async () => {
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

  it("returns status, headers, and body", async () => {
    const { sam, fetchFn } = await setup();
    sam.onStreamConnect = (connection, _command, s) => {
      const response = Buffer.from(
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Test: yes\r\n\r\nhello",
      );
      s.completeStreamConnect(
        connection,
        Buffer.concat([Buffer.from("STREAM STATUS RESULT=OK\n"), response]),
      );
    };

    const response = await withTimeout(
      fetchFn("http://example.i2p/path?q=1"),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("x-test")).toBe("yes");
    expect(await response.text()).toBe("hello");

    const connectCommand = sam.commands.find(
      (command) => command.name === "STREAM CONNECT",
    );
    expect(connectCommand?.args.DESTINATION).toBe("example.i2p");
    expect(connectCommand?.args.TO_PORT).toBe("80");
  });

  it("forwards request headers and body", async () => {
    const { sam, fetchFn } = await setup();
    sam.onStreamConnect = (connection, _command, s) => {
      const response = Buffer.from(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
      );
      s.completeStreamConnect(
        connection,
        Buffer.concat([Buffer.from("STREAM STATUS RESULT=OK\n"), response]),
      );
    };

    const response = await withTimeout(
      fetchFn("http://example.i2p/submit", {
        method: "POST",
        headers: {
          "Content-Type": "text/plain",
          "X-Test": "yes",
        },
        body: "payload",
      }),
    );
    expect(await response.text()).toBe("ok");
    const requestData = (
      await sam.waitForStreamData((_id, data) =>
        data.toString().includes("/submit"),
      )
    ).toString();
    expect(requestData).toMatch(/^POST \/submit HTTP\/1\.1\r\n/);
    expect(requestData).toMatch(/Content-Type: text\/plain/i);
    expect(requestData).toMatch(/X-Test: yes/i);
    expect(requestData).toMatch(/Content-Length: 7/i);
    expect(requestData.endsWith("\r\n\r\npayload")).toBe(true);
  });

  it("sends Connection: close so close-delimited responses finish", async () => {
    const { sam, fetchFn } = await setup();
    sam.onStreamConnect = (connection, _command, s) => {
      const response = Buffer.from("HTTP/1.1 200 OK\r\n\r\nhello");
      s.completeStreamConnect(
        connection,
        Buffer.concat([Buffer.from("STREAM STATUS RESULT=OK\n"), response]),
      );
      connection.socket.end();
    };

    const response = await withTimeout(
      fetchFn("http://example.i2p/close-delimited"),
    );
    expect(await response.text()).toBe("hello");
    const requestData = Buffer.concat(
      sam.streamData.map((entry) => entry.data),
    ).toString();
    expect(requestData).toContain("Connection: close");
  });

  it("maps CANT_REACH_PEER to a 404 response", async () => {
    const { sam, fetchFn } = await setup();
    sam.onStreamConnect = (connection, _command, s) => {
      s.completeStreamConnect(
        connection,
        "STREAM STATUS RESULT=CANT_REACH_PEER MESSAGE=\"not reachable\"\n",
      );
    };

    const response = await withTimeout(fetchFn("http://example.i2p/"));
    expect(response.status).toBe(404);
  });

  it("maps TIMEOUT to a 408 response", async () => {
    const { sam, fetchFn } = await setup();
    sam.onStreamConnect = (connection, _command, s) => {
      s.completeStreamConnect(
        connection,
        "STREAM STATUS RESULT=TIMEOUT MESSAGE=\"stream timeout\"\n",
      );
    };

    const response = await withTimeout(fetchFn("http://example.i2p/"));
    expect(response.status).toBe(408);
  });

  it("rejects instead of hanging on unexpected errors", async () => {
    const { sam, fetchFn } = await setup();
    sam.onStreamConnect = (connection, _command, s) => {
      s.completeStreamConnect(
        connection,
        "STREAM STATUS RESULT=I2P_ERROR MESSAGE=\"boom\"\n",
      );
    };

    await expect(
      withTimeout(fetchFn("http://example.i2p/")),
    ).rejects.toThrow(/I2P_ERROR|boom/);
  });
});
