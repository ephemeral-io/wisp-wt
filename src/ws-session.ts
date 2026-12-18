import { ReverseWebSocket } from "./reverse.ts";
import {
  EXT_ID,
  WISP_CLOSE_REASON,
  WS_PKT,
  WS_STREAM_TYPE,
  WispCloseError,
  type WispExtension,
  dataView,
  decodeInfo,
  encodeInfo,
  encodeWsConnectPayload,
  encodeWsPacket,
  getGlobalCtor,
  parseServerInfo,
  toError,
  utf8Encode,
  utf8Decode,
} from "./protocol.ts";
import type {
  AuthProxyRoute,
  WebSocketConstructor,
  WebSocketLike,
  WispClientOptions,
  WispSession,
  WispTcpStream,
  WispTcpStreamEvents,
  WispUdpFlow,
  WispUdpFlowEvents,
} from "./types.ts";

const MAX_PACKET = 64 * 1024;

interface WsStreamState {
  isUdp: boolean;
  limit: number;
  sent: number;
  out: Uint8Array[];
  outBytes: number;
  done: boolean;
  scheduled: boolean;
  onData: (data: Uint8Array) => void;
  onEnd?: () => void;
  onDrain?: () => void;
  onClose: (err: Error | null) => void;
  pump: () => void;
}

export class WispWebSocketSession implements WispSession {
  readonly kind = "websocket" as const;
  motd: string | null = null;
  readonly maxDatagramSize: number | null = 1200;
  authProxyRoutes: AuthProxyRoute[] = [];
  activeTcpStreams = 0;
  activeUdpFlows = 0;
  bytesTx = 0;
  bytesRx = 0;

  readonly extensions: Set<number>;
  private readonly ws: WebSocketLike;
  private reverse?: ReverseWebSocket;
  private initialCredit: number;
  private nextId = 1;
  private closed = false;
  private closeError: Error | null = null;
  private readonly streams = new Map<number, WsStreamState>();
  private readonly closeListeners: Array<(err: Error | null) => void> = [];

  private constructor(
    ws: WebSocketLike,
    initialCredit: number,
    extensions: Set<number>,
    motd: string | null,
    authProxyRoutes: AuthProxyRoute[],
  ) {
    this.extensions = extensions;
    this.ws = ws;
    this.initialCredit = initialCredit;
    this.motd = motd;
    this.authProxyRoutes = authProxyRoutes;
    this.ws.onerror = null;
    this.ws.onmessage = (e) => {
      const m = toUint8Array(e.data);
      this.bytesRx += m.length;
      this.onPacket(m);
    };
    this.ws.onclose = () => {
      this.handleClosed(new Error("wisp websocket closed"));
    };
  }

  static connect(
    url: string,
    opts: Pick<WispClientOptions, "authToken" | "wispVersion" | "WebSocketImpl" | "onIncomingConnection">,
    signal?: AbortSignal,
  ): Promise<WispWebSocketSession> {
    const WS = opts.WebSocketImpl ?? getGlobalCtor<WebSocketConstructor>("WebSocket");
    if (!WS) {
      return Promise.reject(new Error("WebSocket is not available in this environment"));
    }

    if (opts.wispVersion === 1 && opts.authToken) {
      return Promise.reject(new Error("Bearer authentication requires Wisp v2"));
    }
    const connectUrl = url;
    return new Promise<WispWebSocketSession>((resolve, reject) => {
      let settled = false;
      const extensions = new Set<number>();
      const label = url.split(/[?#]/)[0];
      let motd: string | null = null;
      let authProxyRoutes: AuthProxyRoute[] = [];
      const useV2 = (opts.wispVersion ?? 2) === 2;
      const ws = useV2 ? new WS(connectUrl, ["wisp-v2"]) : new WS(connectUrl);
      ws.binaryType = "arraybuffer";

      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        signal?.removeEventListener("abort", cancel);
        try {
          ws.close();
        } catch {
          // Ignore close error.
        }
        reject(err);
      };

      const cancel = () => fail(new Error("WebSocket handshake cancelled"));
      signal?.addEventListener("abort", cancel, { once: true });
      ws.onerror = () => fail(new Error(`WebSocket connection to ${label} failed`));
      ws.onclose = (ev: unknown) => {
        const closeEv = ev as { code?: number; reason?: string } | undefined;
        const code = closeEv?.code ?? 1006;
        const reason = closeEv?.reason ? `, reason=${closeEv.reason}` : "";
        fail(new Error(`WebSocket closed during handshake (${label}, code=${code}${reason})`));
      };
      ws.onmessage = (e) => {
        const m = toUint8Array(e.data);
        if (settled) return;
        if (m.length < 5 || dataView(m).getUint32(1, true) !== 0) return fail(new Error("Invalid WebSocket handshake"));
        const type = m[0];
        if (type === WS_PKT.INFO) {
          try {
            const info = decodeInfo(m.subarray(5));
            const parsedInfo = parseServerInfo(info.extensions);
            motd = parsedInfo.motd;
            authProxyRoutes = parsedInfo.authProxyRoutes;
            const exts: WispExtension[] = [{ id: EXT_ID.UDP, data: new Uint8Array(0) }];
            for (const ext of info.extensions) extensions.add(ext.id);
            if (extensions.has(EXT_ID.ABSOLUTE_CREDIT)) {
              exts.push({ id: EXT_ID.ABSOLUTE_CREDIT, data: new Uint8Array() });
            }
            if (opts.onIncomingConnection && extensions.has(EXT_ID.REVERSE)) {
              const source = info.extensions.find((e) => e.id === EXT_ID.REVERSE)?.data;
              exts.push({ id: EXT_ID.REVERSE, data: source?.[0] === 1 ? Uint8Array.from(source[1] === 2 ? [1, 2] : [1]) : new Uint8Array() });
            }
            if (opts.authToken) {
              exts.push({ id: EXT_ID.BEARER_AUTH, data: utf8Encode(opts.authToken) });
            }
            ws.send(
              encodeWsPacket(WS_PKT.INFO, 0, encodeInfo({ major: 2, minor: 1, extensions: exts })),
            );
          } catch (err) {
            fail(toError(err));
          }
          return;
        }
        if (type === WS_PKT.CONTINUE && m.length >= 9) {
          settled = true;
          signal?.removeEventListener("abort", cancel);
          // Legacy unkernel v1 servers append "kw" and DNS/echo flags.
          if (m[9] === 0x6b && m[10] === 0x77) {
            if ((m[11] ?? 0) & 1) extensions.add(EXT_ID.DNS);
            if ((m[11] ?? 0) & 2) extensions.add(EXT_ID.ECHO);
          }
          const credit = dataView(m).getUint32(5, true);
          const session = new WispWebSocketSession(ws, credit, extensions, motd, authProxyRoutes);
          if (opts.onIncomingConnection && extensions.has(EXT_ID.REVERSE)) {
            session.reverse = new ReverseWebSocket(opts.onIncomingConnection, (data) => session.trySend(data));
          }
          resolve(session);
          return;
        }
        if (type === WS_PKT.CLOSE) {
          const reason = m[5] ?? WISP_CLOSE_REASON.UNSPECIFIED;
          fail(new WispCloseError(reason));
        }
      };
    });
  }

  private onPacket(m: Uint8Array): void {
    if (m.length < 5) return;
    const dv = dataView(m);
    const id = dv.getUint32(1, true);
    if (m[0] === EXT_ID.REVERSE) {
      this.reverse?.packet(id, m.subarray(5));
      return;
    }
    const st = this.streams.get(id);
    if (!st) return;

    switch (m[0]) {
      case WS_PKT.DATA:
        st.onData(m.subarray(5));
        break;
      case WS_PKT.CONTINUE:
        if (st.isUdp) break;
        if (this.extensions.has(EXT_ID.ABSOLUTE_CREDIT)) {
          if (m.length !== 13) return this.closeStream(id, new Error("Invalid absolute CONTINUE"));
          const limit = Number(dv.getBigUint64(5, true));
          if (!Number.isSafeInteger(limit) || limit > st.sent + this.initialCredit) {
            return this.closeStream(id, new Error("Invalid stream credit limit"));
          }
          st.limit = Math.max(st.limit, limit);
        } else if (m.length >= 9) {
          st.limit = st.sent + dv.getUint32(5, true);
        }
        st.pump();
        break;
      case WS_PKT.CLOSE: {
        const reason = m[5] ?? WISP_CLOSE_REASON.UNSPECIFIED;
        if (reason === WISP_CLOSE_REASON.VOLUNTARY) {
          st.onEnd?.();
          this.closeStream(id, null);
        } else {
          this.closeStream(id, new WispCloseError(reason));
        }
        break;
      }
    }
  }

  private trySend(pkt: Uint8Array): boolean {
    if (this.closed || this.ws.readyState !== 1) return false;
    try {
      this.ws.send(pkt);
      this.bytesTx += pkt.length;
      return true;
    } catch {
      return false;
    }
  }

  private closeStream(id: number, err: Error | null, silent = false): void {
    const st = this.streams.get(id);
    if (!st || st.done) return;
    st.done = true;
    this.streams.delete(id);
    if (st.isUdp) {
      this.activeUdpFlows = Math.max(0, this.activeUdpFlows - 1);
    } else {
      this.activeTcpStreams = Math.max(0, this.activeTcpStreams - 1);
    }
    if (!silent) {
      st.onClose(err);
    }
  }

  openRequest(kind: number, data: Uint8Array, events: WispTcpStreamEvents): WispTcpStream {
    const stream = this.openWsStream(kind, kind === EXT_ID.ECHO ? utf8Decode(data) : "", 0, events);
    if (kind === EXT_ID.DNS) stream.write(data);
    return stream;
  }

  openTcpStream(host: string, port: number, events: WispTcpStreamEvents): WispTcpStream {
    return this.openWsStream(WS_STREAM_TYPE.TCP, host, port, events);
  }

  openHttpProxy(routeId: string, events: WispTcpStreamEvents): WispTcpStream {
    return this.openWsStream(WS_STREAM_TYPE.HTTP_PROXY, routeId, 0, events);
  }

  private openWsStream(
    streamType: number,
    host: string,
    port: number,
    events: WispTcpStreamEvents,
  ): WispTcpStream {
    const id = this.nextId++;
    this.activeTcpStreams++;

    const st: WsStreamState = {
      isUdp: false,
      limit: this.initialCredit,
      sent: 0,
      out: [],
      outBytes: 0,
      done: false,
      scheduled: false,
      onData: (d) => events.onData(d),
      onEnd: () => events.onEnd(),
      onDrain: () => events.onDrain(),
      onClose: (err) => events.onClose(err),
      pump: () => {
        st.scheduled = false;
        if (st.done || this.closed) return;
        const before = st.outBytes;
        while (st.out.length > 0 && st.sent < st.limit) {
          let n = 0;
          let k = 0;
          while (k < st.out.length && n + st.out[k]!.length <= MAX_PACKET) {
            n += st.out[k++]!.length;
          }
          if (k === 0) {
            n = st.out[0]!.length;
            k = 1;
          }
          const pkt = new Uint8Array(5 + n);
          pkt[0] = WS_PKT.DATA;
          new DataView(pkt.buffer).setUint32(1, id, true);
          let off = 5;
          for (const chunk of st.out.splice(0, k)) {
            pkt.set(chunk, off);
            off += chunk.length;
          }
          if (!this.trySend(pkt)) return this.closeStream(id, new Error("WebSocket send failed"));
          st.sent++;
          st.outBytes -= n;
        }
        if (st.outBytes < before) {
          st.onDrain?.();
        }
      },
    };
    this.streams.set(id, st);

    const connectPkt = encodeWsPacket(
      WS_PKT.CONNECT,
      id,
      encodeWsConnectPayload(streamType, host, port),
    );
    if (!this.trySend(connectPkt)) queueMicrotask(() => this.closeStream(id, new Error("WebSocket send failed")));
    queueMicrotask(() => {
      if (!st.done) events.onConnect();
    });

    return {
      write(data: Uint8Array) {
        if (st.done || data.length === 0) return;
        for (let off = 0; off < data.length; off += MAX_PACKET) {
          st.out.push(new Uint8Array(data.subarray(off, off + MAX_PACKET)));
        }
        st.outBytes += data.length;
        if (!st.scheduled) {
          st.scheduled = true;
          queueMicrotask(st.pump);
        }
      },
      end() {
        // Wisp-WS has no half-close FIN; stream stays open until server or destroy().
      },
      destroy: () => {
        if (st.done) return;
        this.closeStream(id, null, true);
        if (!this.closed) {
          const pkt = encodeWsPacket(WS_PKT.CLOSE, id, Uint8Array.of(WISP_CLOSE_REASON.VOLUNTARY));
          this.trySend(pkt);
        }
      },
      pause() {},
      resume() {},
      get buffered() {
        return st.outBytes;
      },
    };
  }

  openUdpFlow(host: string, port: number, events: WispUdpFlowEvents): WispUdpFlow {
    const id = this.nextId++;
    this.activeUdpFlows++;

    const st: WsStreamState = {
      isUdp: true,
      limit: Number.POSITIVE_INFINITY,
      sent: 0,
      out: [],
      outBytes: 0,
      done: false,
      scheduled: false,
      onData: (d) => events.onMessage(d),
      onClose: (err) => events.onClose(err),
      pump: () => {},
    };
    this.streams.set(id, st);

    const connectPkt = encodeWsPacket(
      WS_PKT.CONNECT,
      id,
      encodeWsConnectPayload(WS_STREAM_TYPE.UDP, host, port),
    );
    if (!this.trySend(connectPkt)) queueMicrotask(() => this.closeStream(id, new Error("WebSocket send failed")));
    queueMicrotask(() => {
      if (!st.done) events.onOpen?.();
    });

    return {
      flowId: id,
      send: (data: Uint8Array) => {
        if (st.done || this.closed || data.length > 65507 || (this.ws.bufferedAmount ?? 0) >= 1 << 20) return;
        const pkt = encodeWsPacket(WS_PKT.DATA, id, data);
        this.trySend(pkt);
      },
      close: () => {
        if (st.done) return;
        this.closeStream(id, null);
        if (!this.closed) {
          const pkt = encodeWsPacket(WS_PKT.CLOSE, id, Uint8Array.of(WISP_CLOSE_REASON.VOLUNTARY));
          this.trySend(pkt);
        }
      },
    };
  }

  close(): void {
    this.handleClosed(null);
    try {
      this.ws.close();
    } catch {
      // Ignore already-closed socket.
    }
  }

  onClosed(cb: (err: Error | null) => void): void {
    if (this.closed) {
      cb(this.closeError);
      return;
    }
    this.closeListeners.push(cb);
  }

  private handleClosed(err: Error | null): void {
    if (this.closed) return;
    this.closed = true;
    this.closeError = err;
    this.reverse?.close();
    for (const id of this.streams.keys()) {
      this.closeStream(id, err);
    }
    for (const cb of this.closeListeners) {
      cb(err);
    }
    this.closeListeners.length = 0;
  }
}

function toUint8Array(data: unknown): Uint8Array {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return new Uint8Array(0);
}
