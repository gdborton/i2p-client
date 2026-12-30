import net from "net";
import dgram from "dgram";

export const samHost = process.env.I2P_SAM_HOST ?? "127.0.0.1";
export const samTcpPort = parseInt(
  process.env.I2P_SAM_TCP_PORT ?? "7656",
  10,
);
export const samUdpPort = parseInt(
  process.env.I2P_SAM_UDP_PORT ?? "7655",
  10,
);
export const i2cpHost = process.env.I2P_I2CP_HOST ?? "127.0.0.1";
export const i2cpPort = parseInt(process.env.I2P_I2CP_PORT ?? "7654", 10);
export const routerType = (process.env.I2P_ROUTER ?? "java").toLowerCase();
export const isI2pd = routerType === "i2pd";

// Helper to check if a TCP port is open
export async function isTcpPortOpen(port: number, host = "127.0.0.1") {
  return new Promise<boolean>((resolve) => {
    const socket = new net.Socket();
    socket.setTimeout(1000);
    socket.once("connect", () => {
      socket.destroy();
      resolve(true);
    });
    socket.once("timeout", () => {
      socket.destroy();
      resolve(false);
    });
    socket.once("error", () => {
      resolve(false);
    });
    socket.connect(port, host);
  });
}

// Helper to check if a UDP port is open (best effort)
export async function isUdpPortOpen(port: number, host = "127.0.0.1") {
  return new Promise<boolean>((resolve) => {
    const socket = dgram.createSocket("udp4");
    socket.once("error", () => {
      socket.close();
      resolve(false);
    });
    socket.send(Buffer.from("test"), port, host, (err) => {
      socket.close();
      resolve(!err);
    });
  });
}
