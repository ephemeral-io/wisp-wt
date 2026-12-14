import { EXT_ID, utf8Encode } from "./protocol.ts";
import { WispClient } from "./client.ts";
import type { WispClientOptions, WispSession, WispSessionSnapshot, WispTransportMode, WispUdpFlowEvents } from "./types.ts";

/** Structural match for unkernel's NetConnectionEvents (js/core/net.ts). */
export interface UnkernelNetConnectionEvents {
  onConnect(): void;
  onData(data: Uint8Array): void;
  onEnd(): void;
  onDrain(): void;
  onClose(error: Error | null): void;
}

/** Structural match for unkernel's NetConnection (js/core/net.ts). */
export interface UnkernelNetConnection {
  write(data: Uint8Array): void;
  end(): void;
  destroy(): void;
  pause(): void;
  resume(): void;
  readonly buffered: number;
}

/** Structural match for unkernel's NetBackend (js/core/net.ts). */
export interface UnkernelNetBackend {
  connect(
    addr: { host: string; port: number },
    ev: UnkernelNetConnectionEvents,
  ): UnkernelNetConnection;
  udp(addr: { host: string; port: number }, ev: WispUdpFlowEvents): { send(data: Uint8Array): void; close(): void };
  resolve(query: Uint8Array): Promise<Uint8Array | null>;
  ping(host: string, timeoutMs: number): Promise<boolean>;
  lookup(name: string): Promise<string[]>;
  close?(): void;
}

export interface WispWtBackend extends UnkernelNetBackend {
  readonly client: WispClient;
  stats(): WispSessionSnapshot;
  setMode(mode: WispTransportMode): void;
  close(): void;
}

// 198.18.0.0/15 benchmark/documentation range used by unkernel's net-wisp.ts for synthetic DNS.
const FAKE_BASE = ((198 << 24) | (18 << 16)) >>> 0;
const FAKE_SIZE = 1 << 17;

const isIPv4 = (s: string): boolean => {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return false;
  return s.split(".").every((p) => Number(p) <= 255);
};
const ip4 = (s: string) => s.split(".").reduce((a, b) => ((a << 8) | Number(b)) >>> 0, 0);

/**
 * Creates a drop-in unkernel `NetBackend` backed by Wisp-over-WebTransport
 * with automatic Wisp-over-WebSocket fallback.
 *
 * @example
 * ```ts
 * const net = wispWtBackend("https://relay.example.com/");
 * // or with options:
 * const netWithAuth = wispWtBackend({ url: "https://relay.example.com/", authToken: "secret" });
 * ```
 */
export function wispWtBackend(options: WispClientOptions | string | WispClient): WispWtBackend {
  const client = options instanceof WispClient ? options :
    new WispClient(typeof options === "string" ? { url: options } : options);
  const nameToIp = new Map<string, number>();
  const ipToName = new Map<number, string>();
  let nextFake = 1;

  const touch = (name: string, ip: number) => {
    nameToIp.delete(name);
    nameToIp.set(name, ip);
  };
  const target = (host: string) => {
    if (!isIPv4(host)) return host.toLowerCase();
    const ip = ip4(host);
    const name = ipToName.get(ip);
    if (name) touch(name, ip);
    return name ?? host;
  };

  return {
    client,
    connect({ host, port }, ev): UnkernelNetConnection {
      const resolvedHost = target(host);
      return client.openStreamWithConnect((sess) => {
        const proxyRoute = sess.authProxyRoutes.find(
          (r) => r.virtualHost?.toLowerCase() === resolvedHost,
        );
        if (proxyRoute) {
          return sess.openHttpProxy(proxyRoute.id, ev);
        }
        return sess.openTcpStream(resolvedHost, port, ev);
      }, ev);
    },
    udp({ host, port }, ev) {
      let closed = false;
      const flow = client.openUdpFlow(target(host), port, {
        onMessage: (data) => { if (!closed) ev.onMessage(data); },
        onClose: (err) => { if (!closed) ev.onClose(err); },
      });
      return {
        send: (data) => { if (!closed) flow.send(data); },
        close() { closed = true; flow.close(); },
      };
    },
    async resolve(query) {
      const session = await client.connect().catch(() => null);
      if (!session?.extensions.has(EXT_ID.DNS)) return null;
      // Virtual auth-proxy hosts need synthetic addresses for dispatch by name.
      if (session.authProxyRoutes.some((route) => route.virtualHost?.toLowerCase() === questionName(query))) return null;
      return request(session, EXT_ID.DNS, query, 10000);
    },
    async ping(host, timeoutMs) {
      const session = await client.connect().catch(() => null);
      if (!session?.extensions.has(EXT_ID.ECHO)) {
        throw Object.assign(new Error("Relay does not support ICMP echo"), { code: "ENOTSUP" });
      }
      return request(session, EXT_ID.ECHO, utf8Encode(target(host)), timeoutMs).then(() => true, () => false);
    },
    lookup(name: string): Promise<string[]> {
      const normalized = name.trim().toLowerCase();
      if (!normalized) {
        return Promise.reject(Object.assign(new Error("Empty hostname"), { code: "ENOTFOUND" }));
      }
      if (isIPv4(normalized)) {
        return Promise.resolve([normalized]);
      }
      let ip = nameToIp.get(normalized);
      if (ip === undefined) {
        if (nextFake < FAKE_SIZE) ip = (FAKE_BASE + nextFake++) >>> 0;
        else {
          const [old, oldIp] = nameToIp.entries().next().value!;
          nameToIp.delete(old);
          ip = oldIp;
        }
        ipToName.set(ip, normalized);
      }
      touch(normalized, ip);
      return Promise.resolve([`${ip >>> 24}.${(ip >>> 16) & 255}.${(ip >>> 8) & 255}.${ip & 255}`]);
    },
    stats() {
      return client.stats();
    },
    setMode(mode: WispTransportMode) {
      client.setMode(mode);
    },
    close() {
      client.close();
    },
  };
}

// WT responses can be split at any byte. Only FIN completes a successful response.
function request(session: WispSession, kind: number, data: Uint8Array, timeoutMs: number): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const chunks: Uint8Array[] = [];
    let length = 0;
    const stream = session.openRequest(kind, data, {
      onConnect() {},
      onDrain() {},
      onData(chunk) {
        length += chunk.length;
        if (length > 65535) {
          clearTimeout(timer);
          stream.destroy();
          reject(new Error("Oversized relay response"));
        } else chunks.push(chunk);
      },
      onEnd() {
        clearTimeout(timer);
        if (kind === EXT_ID.DNS && length < 12) return reject(new Error("Incomplete DNS answer"));
        const answer = new Uint8Array(length);
        let off = 0;
        for (const chunk of chunks) { answer.set(chunk, off); off += chunk.length; }
        resolve(answer);
      },
      onClose(error) {
        clearTimeout(timer);
        reject(error ?? new Error("Relay closed before response"));
      },
    });
    const timer = setTimeout(() => {
      stream.destroy();
      reject(new Error("Relay request timed out"));
    }, timeoutMs);
  });
}

function questionName(query: Uint8Array): string | undefined {
  const labels = [];
  let offset = 12;
  while (offset < query.length) {
    const n = query[offset++]!;
    if (!n) return labels.join(".").toLowerCase();
    if (n > 63 || offset + n > query.length) break;
    labels.push(String.fromCharCode(...query.subarray(offset, offset + n)));
    offset += n;
  }
}
