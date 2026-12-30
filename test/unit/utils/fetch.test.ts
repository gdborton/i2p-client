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
  let servers: FakeSamServer[] = [];
  let sessions: PrimarySession[] = [];

  const setup = async (timeoutMs?: number) => {
    const sam = await FakeSamServer.start();
    servers.push(sam);
    const primary = new PrimarySession({
      host: sam.host,
      tcpPort: sam.port,
      udpPort: sam.udpPort,
      privateKey: "private",
    });
    sessions.push(primary);
    const fetchFn = await createFetch({ session: primary, timeoutMs });
    return { sam, fetchFn };
  };

  afterEach(async () => {
    for (const session of sessions) {
      try {
        session.close();
      } catch {}
    }
    sessions = [];
    for (const sam of servers) {
      await sam.close();
    }
    servers = [];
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
    const requestData = (
      await sam.waitForStreamData((_id, data) =>
        data.toString().includes("/close-delimited"),
      )
    ).toString();
    expect(requestData).toContain("Connection: close");
  });

  it("sends body and headers from a Request input", async () => {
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

    const request = new Request("http://example.i2p/from-request", {
      method: "POST",
      headers: { "X-Request": "yes" },
      body: "request-body",
    });
    const response = await withTimeout(fetchFn(request));
    expect(await response.text()).toBe("ok");
    const requestData = (
      await sam.waitForStreamData((_id, data) =>
        data.toString().includes("/from-request"),
      )
    ).toString();
    expect(requestData).toMatch(/^POST \/from-request HTTP\/1\.1\r\n/);
    expect(requestData).toMatch(/X-Request: yes/i);
    expect(requestData.endsWith("\r\n\r\nrequest-body")).toBe(true);
  });

  it("follows HTTP redirects", async () => {
    const { sam, fetchFn } = await setup();
    sam.onStreamConnect = (connection, command, s) => {
      if (command.args.DESTINATION === "example.i2p") {
        s.completeStreamConnect(
          connection,
          Buffer.from(
            "STREAM STATUS RESULT=OK\nHTTP/1.1 302 Found\r\nLocation: http://target.i2p/final\r\nContent-Length: 0\r\n\r\n",
          ),
        );
      } else {
        s.completeStreamConnect(
          connection,
          Buffer.from(
            "STREAM STATUS RESULT=OK\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone",
          ),
        );
      }
    };

    const response = await withTimeout(fetchFn("http://example.i2p/start"));
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("done");
    const connects = sam.commands.filter(
      (command) => command.name === "STREAM CONNECT",
    );
    expect(connects.map((cmd) => cmd.args.DESTINATION)).toEqual([
      "example.i2p",
      "target.i2p",
    ]);
  });

  it("times out stalled requests", async () => {
    const { sam, fetchFn } = await setup(50);
    sam.onStreamConnect = () => {};

    await expect(
      withTimeout(fetchFn("http://example.i2p/slow"), 300),
    ).rejects.toThrow(/request timed out after 50ms/i);
  });

  it("rejects https URLs instead of sending plain HTTP", async () => {
    const { sam, fetchFn } = await setup();
    sam.onStreamConnect = (connection, _command, s) => {
      s.completeStreamConnect(connection);
    };

    await expect(
      withTimeout(fetchFn("https://example.i2p/secure")),
    ).rejects.toThrow(/https|TLS/i);
    expect(
      sam.commands.some((command) => command.name === "STREAM CONNECT"),
    ).toBe(false);
  });

  it("rejects CANT_REACH_PEER as a network error", async () => {
    const { sam, fetchFn } = await setup();
    sam.onStreamConnect = (connection, _command, s) => {
      s.completeStreamConnect(
        connection,
        "STREAM STATUS RESULT=CANT_REACH_PEER MESSAGE=\"not reachable\"\n",
      );
    };

    await expect(
      withTimeout(fetchFn("http://example.i2p/")),
    ).rejects.toThrow(/CANT_REACH_PEER/);
  });

  it("rejects TIMEOUT as a network error", async () => {
    const { sam, fetchFn } = await setup();
    sam.onStreamConnect = (connection, _command, s) => {
      s.completeStreamConnect(
        connection,
        "STREAM STATUS RESULT=TIMEOUT MESSAGE=\"stream timeout\"\n",
      );
    };

    await expect(
      withTimeout(fetchFn("http://example.i2p/")),
    ).rejects.toThrow(/TIMEOUT/);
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
