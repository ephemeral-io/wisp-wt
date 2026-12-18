import { acceptWebTransport } from "./reverse.ts";
import {
  CONTROL_MSG,
  EXT_ID,
  STREAM_KIND,
  WISP_CLOSE_REASON,
  WispCloseError,
  type WispExtension,
  dataView,
  decodeInfo,
  decodeVarint,
  encodeControlFrame,
  encodeHttpProxyConnectHeader,
  encodeInfo,
  encodeTcpConnectHeader,
  encodeUdpBindPayload,
  encodeUdpClosePayload,
  encodeVarint,
  getGlobalCtor,
  parseServerInfo,
  toError,
  utf8Encode,
} from "./protocol.ts";
import type {
  AuthProxyRoute,
  WebTransportConstructor,
  WebTransportLike,
  WispClientOptions,
  WispSession,
  WispTcpStream,
  WispTcpStreamEvents,
  WispUdpFlow,
  WispUdpFlowEvents,
} from "./types.ts";

interface PendingUdpBind {
  resolve: () => void;
  reject: (err: Error) => void;
}

interface ActiveUdpFlow {
  events: WispUdpFlowEvents;
  closed: boolean;
}

const MAX_CONTROL_FRAME_BYTES = 65_536;

export class WispTransportStallError extends Error {
  constructor() {
    super("WebTransport relay stopped responding to new streams");
    this.name = "WispTransportStallError";
  }
}

export class WispWebTransportSession implements WispSession {
  readonly kind = "webtransport" as const;
  motd: string | null = null;
  maxDatagramSize: number | null = null;
  authProxyRoutes: AuthProxyRoute[] = [];
  activeTcpStreams = 0;
  activeUdpFlows = 0;
  bytesTx = 0;
  bytesRx = 0;

  readonly extensions = new Set<number>();
  private readonly tcpClosers = new Set<(err: Error) => void>();
  private pendingPackets = 0;
  private readonly abort = new AbortController();
  private readonly transport: WebTransportLike;
  private readonly streamProbeMs: number;
  private probeTimer?: ReturnType<typeof setTimeout>;
  private responses = 0;
  private ctrlWriter: WritableStreamDefaultWriter<Uint8Array> | null = null;
  private ctrlReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  private dgramWriter: WritableStreamDefaultWriter<Uint8Array> | null = null;
  private closed = false;
  private closeError: Error | null = null;
  private ctrlRemainder: Uint8Array | null = null;
  private readonly closeListeners: Array<(err: Error | null) => void> = [];
  private nextFlowId = 1;
  private readonly pendingUdpBinds = new Map<number, PendingUdpBind>();
  private readonly udpFlows = new Map<number, ActiveUdpFlow>();

  private constructor(transport: WebTransportLike, streamProbeMs = 0) {
    this.transport = transport;
    this.streamProbeMs = streamProbeMs;
  }

  static async connect(
    url: string,
    opts: Pick<WispClientOptions, "serverCertificateHashes" | "authToken" | "WebTransportImpl" | "onIncomingConnection" | "streamProbeMs">,
    signal?: AbortSignal,
  ): Promise<WispWebTransportSession> {
    const WT = opts.WebTransportImpl ?? getGlobalCtor<WebTransportConstructor>("WebTransport");
    if (!WT) {
      throw new Error("WebTransport is not available in this environment");
    }

    const wtOpts = opts.serverCertificateHashes
      ? { serverCertificateHashes: opts.serverCertificateHashes }
      : undefined;
    const transport = new WT(url, wtOpts);
    const session = new WispWebTransportSession(transport, opts.streamProbeMs);
    // ready and closed may both reject during a failed handshake.
    void transport.closed.then(
      () => session.handleSessionClosed(null),
      (err) => session.handleSessionClosed(toError(err)),
    );
    const cancel = () => session.close();
    signal?.addEventListener("abort", cancel, { once: true });
    try {
      try {
        await transport.ready;
      } catch (err) {
        const base = toError(err);
        throw new Error(`WebTransport connection to ${url.split(/[?#]/)[0]} failed: ${base.message}`, { cause: base });
      }
      if (session.closed) throw new Error("WebTransport closed during handshake");
      const incoming = transport.incomingBidirectionalStreams;
      await session.handshake(opts.authToken, !!incoming && !!opts.onIncomingConnection);
      if (incoming && opts.onIncomingConnection && session.extensions.has(EXT_ID.REVERSE)) {
        void acceptWebTransport(incoming, opts.onIncomingConnection, session.abort.signal)
          .catch(() => session.close());
      }
      if (session.closed) throw new Error("WebTransport closed during handshake");
      return session;
    } catch (err) {
      session.close();
      throw err;
    } finally {
      signal?.removeEventListener("abort", cancel);
    }
  }

  private async handshake(authToken?: string, reverse = false): Promise<void> {
    const ctrl = await this.transport.createBidirectionalStream();
    this.ctrlWriter = ctrl.writable.getWriter();
    this.ctrlReader = ctrl.readable.getReader();

    const exts: WispExtension[] = [
      { id: EXT_ID.UDP, data: new Uint8Array(0) },
      { id: EXT_ID.UDP_DATA, data: new Uint8Array(0) },
      { id: EXT_ID.STREAM_OPEN_CONFIRM, data: new Uint8Array(0) },
    ];
    if (reverse) exts.push({ id: EXT_ID.REVERSE, data: Uint8Array.of(1, 2) });
    if (authToken) {
      exts.push({ id: EXT_ID.BEARER_AUTH, data: utf8Encode(authToken) });
    }
    const infoBytes = encodeInfo({ major: 2, minor: 1, extensions: exts });
    const frame = encodeControlFrame(CONTROL_MSG.INFO, infoBytes);
    const firstPacket = new Uint8Array(1 + frame.length);
    firstPacket[0] = STREAM_KIND.CONTROL;
    firstPacket.set(frame, 1);
    await this.ctrlWriter.write(firstPacket);

    const serverInfoFrame = await this.readControlFrame();
    if (serverInfoFrame.type === CONTROL_MSG.CLOSE) {
      throw new WispCloseError(serverInfoFrame.payload[0] ?? WISP_CLOSE_REASON.UNSPECIFIED);
    }
    if (serverInfoFrame.type !== CONTROL_MSG.INFO) {
      throw new Error(`Expected SERVER_INFO (0x05), got 0x${serverInfoFrame.type.toString(16)}`);
    }
    const info = decodeInfo(serverInfoFrame.payload);
    for (const ext of info.extensions) this.extensions.add(ext.id);
    const parsedInfo = parseServerInfo(info.extensions);
    this.motd = parsedInfo.motd;
    this.authProxyRoutes = parsedInfo.authProxyRoutes;

    const readyFrame = await this.readControlFrame();
    if (readyFrame.type === CONTROL_MSG.CLOSE) {
      throw new WispCloseError(readyFrame.payload[0] ?? WISP_CLOSE_REASON.UNSPECIFIED);
    }
    if (readyFrame.type !== CONTROL_MSG.READY || readyFrame.payload.length < 6) {
      throw new Error(`Expected READY (0x03), got 0x${readyFrame.type.toString(16)}`);
    }
    const serverMaxDgram = dataView(readyFrame.payload).getUint16(4, true);
    const nativeMaxDgram = this.transport.datagrams.maxDatagramSize ?? serverMaxDgram;
    this.maxDatagramSize = Math.min(serverMaxDgram || 1200, nativeMaxDgram || 1200);

    void this.runControlLoop();
    void this.runDatagramLoop();
  }

  private async readControlBytes(len: number): Promise<Uint8Array> {
    if (this.ctrlRemainder && this.ctrlRemainder.length >= len) {
      const slice = this.ctrlRemainder.subarray(0, len);
      this.ctrlRemainder =
        this.ctrlRemainder.length > len ? this.ctrlRemainder.subarray(len) : null;
      return slice;
    }
    if (!this.ctrlReader) {
      throw new Error("Control stream closed");
    }
    const out = new Uint8Array(len);
    let offset = 0;
    if (this.ctrlRemainder && this.ctrlRemainder.length > 0) {
      out.set(this.ctrlRemainder, 0);
      offset = this.ctrlRemainder.length;
      this.ctrlRemainder = null;
    }
    while (offset < len) {
      const { value, done } = await this.ctrlReader.read();
      if (done || !value) {
        throw new Error("Control stream EOF");
      }
      const take = Math.min(value.length, len - offset);
      out.set(value.subarray(0, take), offset);
      offset += take;
      if (take < value.length) {
        this.ctrlRemainder = value.subarray(take);
        break;
      }
    }
    return out;
  }

  private async readControlFrame(): Promise<{ type: number; payload: Uint8Array }> {
    const hdr = await this.readControlBytes(5);
    const type = hdr[0] ?? 0;
    const len = dataView(hdr).getUint32(1, true);
    if (len > MAX_CONTROL_FRAME_BYTES) {
      throw new Error(`Control frame too large: ${len} bytes`);
    }
    const payload = len > 0 ? await this.readControlBytes(len) : new Uint8Array(0);
    return { type, payload };
  }

  private async runControlLoop(): Promise<void> {
    try {
      while (!this.closed) {
        const frame = await this.readControlFrame();
        if (frame.type === CONTROL_MSG.UDP_BOUND && frame.payload.length >= 5) {
          const flowId = dataView(frame.payload).getUint32(0, true);
          const status = frame.payload[4] ?? WISP_CLOSE_REASON.UNSPECIFIED;
          const pending = this.pendingUdpBinds.get(flowId);
          if (pending) {
            this.pendingUdpBinds.delete(flowId);
            if (status === 0x00) {
              pending.resolve();
            } else {
              pending.reject(new WispCloseError(status));
            }
          }
        } else if (frame.type === CONTROL_MSG.UDP_CLOSE && frame.payload.length >= 5) {
          const flowId = dataView(frame.payload).getUint32(0, true);
          const reason = frame.payload[4] ?? WISP_CLOSE_REASON.UNSPECIFIED;
          this.closeUdpFlow(
            flowId,
            reason === WISP_CLOSE_REASON.VOLUNTARY ? null : new WispCloseError(reason),
          );
        } else if (frame.type === CONTROL_MSG.UDP_DATA && this.extensions.has(EXT_ID.UDP_DATA) &&
                   frame.payload.length >= 4 && frame.payload.length <= 65511) {
          const id = dataView(frame.payload).getUint32(0, true);
          this.udpFlows.get(id)?.events.onMessage(frame.payload.subarray(4));
          this.bytesRx += frame.payload.length;
        } else if (frame.type === CONTROL_MSG.CLOSE) {
          const reason = frame.payload[0] ?? WISP_CLOSE_REASON.UNSPECIFIED;
          this.handleSessionClosed(
            reason === WISP_CLOSE_REASON.VOLUNTARY ? null : new WispCloseError(reason),
          );
          break;
        }
      }
    } catch (err) {
      if (!this.closed) {
        this.handleSessionClosed(toError(err));
      }
    }
  }

  private async runDatagramLoop(): Promise<void> {
    try {
      const reader = this.transport.datagrams.readable.getReader();
      while (!this.closed) {
        const { value, done } = await reader.read();
        if (done || !value) break;
        this.bytesRx += value.length;
        let flowId: number;
        let bytesRead: number;
        try {
          ({ value: flowId, bytesRead } = decodeVarint(value));
        } catch {
          continue;
        }
        const flow = this.udpFlows.get(flowId);
        if (flow && !flow.closed) {
          flow.events.onMessage(value.subarray(bytesRead));
        }
      }
    } catch {
      // Datagram loop exits when transport closes.
    }
  }

  openRequest(kind: number, data: Uint8Array, events: WispTcpStreamEvents): WispTcpStream {
    if (data.length > 65535) throw new RangeError("Request too large");
    const hdr = new Uint8Array(3 + data.length);
    hdr[0] = kind;
    dataView(hdr).setUint16(1, data.length, true);
    hdr.set(data, 3);
    const stream = this.openBidiStream(hdr, events);
    stream.end();
    return stream;
  }

  openTcpStream(host: string, port: number, events: WispTcpStreamEvents): WispTcpStream {
    return this.openBidiStream(encodeTcpConnectHeader(host, port, 0x01), events);
  }

  openHttpProxy(routeId: string, events: WispTcpStreamEvents): WispTcpStream {
    return this.openBidiStream(encodeHttpProxyConnectHeader(routeId, 0x01), events);
  }

  // A transport can still accept writes and acknowledge QUIC packets while
  // all new response streams hang. Test the same path without contacting a
  // destination. A slow DNS server or TCP connect alone cannot fail this test.
  private probe(): void {
    if (this.closed || this.probeTimer !== undefined) return;
    const responses = this.responses;
    const bytes = this.bytesRx;
    const stream = this.openBidiStream(Uint8Array.of(STREAM_KIND.PROBE), {
      onConnect() {}, onData() {}, onEnd() {}, onDrain() {}, onClose() {},
    });
    stream.end();
    this.probeTimer = setTimeout(() => {
      this.probeTimer = undefined;
      stream.destroy();
      if (!this.closed && responses === this.responses && bytes === this.bytesRx) {
        this.handleSessionClosed(new WispTransportStallError());
      }
    }, this.streamProbeMs);
  }

  private openBidiStream(hdr: Uint8Array, events: WispTcpStreamEvents): WispTcpStream {
    const timer = this.streamProbeMs > 0 && hdr[0] !== STREAM_KIND.PROBE
      ? setTimeout(() => this.probe(), this.streamProbeMs) : undefined;
    let done = false;
    let counted = false;
    let detached = false;
    let readEnded = false;
    let writeEnded = false;
    let paused = false;
    let resumeWaiter: (() => void) | null = null;
    let bufferedBytes = 0;
    let writer: WritableStreamDefaultWriter<Uint8Array> | null = null;
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    const writeQueue: Uint8Array[] = [];
    let endRequested = false;
    let pumping = false;
    let connected = false;

    const finish = (err: Error | null, silent = false) => {
      if (done) return;
      clearTimeout(timer);
      done = true;
      this.tcpClosers.delete(finish);
      writeQueue.length = 0;
      bufferedBytes = 0;
      if (counted) {
        counted = false;
        this.activeTcpStreams = Math.max(0, this.activeTcpStreams - 1);
      }
      if (resumeWaiter) {
        const r = resumeWaiter;
        resumeWaiter = null;
        r();
      }
      if (err !== null || silent) {
        if (writer) void writer.abort().catch(() => {});
        if (reader) void reader.cancel().catch(() => {});
      }
      if (!silent && !detached) {
        events.onClose(err);
      }
    };

    this.tcpClosers.add(finish);
    const pumpWrites = async () => {
      if (pumping || !connected || done || !writer) return;
      pumping = true;
      try {
        while (writeQueue.length > 0 && !done) {
          const chunk = writeQueue.shift()!;
          await writer.write(chunk);
          if (done) return;
          this.bytesTx += chunk.length;
          bufferedBytes = Math.max(0, bufferedBytes - chunk.length);
          if (!detached) events.onDrain();
        }
        if (endRequested && !done && !writeEnded) {
          await writer.close();
          writeEnded = true;
          if (readEnded) {
            finish(null);
          }
        }
      } catch (err) {
        finish(toError(err));
      } finally {
        pumping = false;
      }
    };

    void (async () => {
      try {
        if (this.closed) {
          await Promise.resolve(); // Never notify before returning the stream handle.
          throw new Error("WebTransport session is closed");
        }
        const bi = await this.transport.createBidirectionalStream();
        if (done) {
          void bi.writable.abort().catch(() => {});
          void bi.readable.cancel().catch(() => {});
          return;
        }
        counted = true;
        this.activeTcpStreams++;
        writer = bi.writable.getWriter();
        reader = bi.readable.getReader();

        await writer.write(hdr);
        this.bytesTx += hdr.length;
        if (hdr[0] === STREAM_KIND.DNS || hdr[0] === STREAM_KIND.ECHO || hdr[0] === STREAM_KIND.PROBE) {
          // The request is complete. Send FIN before the reply and its FIN can race it.
          await writer.close();
          writeEnded = true;
        }

        // Read 2-byte server connect response [status, flags].
        const resp = new Uint8Array(2);
        let respPos = 0;
        let initialData: Uint8Array | null = null;
        while (respPos < 2) {
          const { value, done: rDone } = await reader.read();
          if (rDone || !value) {
            throw new Error("Stream closed before connect response");
          }
          const take = Math.min(value.length, 2 - respPos);
          resp.set(value.subarray(0, take), respPos);
          respPos += take;
          if (take < value.length) {
            initialData = value.subarray(take);
          }
        }

        if (done) return;
        clearTimeout(timer);
        // Even THROTTLED or an older relay's INVALID_INFO proves liveness.
        this.responses++;
        const status = resp[0] ?? WISP_CLOSE_REASON.UNSPECIFIED;
        if (status !== 0x00) {
          throw new WispCloseError(status);
        }

        connected = true;
        events.onConnect();
        void pumpWrites();

        while (!done) {
          if (paused) {
            await new Promise<void>((resolve) => {
              resumeWaiter = resolve;
            });
            if (done) break;
          }
          const { value, done: rDone } = initialData
            ? { value: initialData, done: false } : await reader.read();
          initialData = null;
          if (done) break;
          if (paused && value && !rDone) {
            initialData = value;
            continue;
          }
          if (rDone) {
            readEnded = true;
            events.onEnd();
            if (writeEnded) {
              finish(null);
            }
            break;
          }
          if (value && value.length > 0) {
            this.bytesRx += value.length;
            events.onData(value);
          }
        }
      } catch (err) {
        finish(toError(err));
      }
    })();

    return {
      write(data: Uint8Array) {
        if (done || endRequested || !data.length) return;
        const copy = new Uint8Array(data);
        writeQueue.push(copy);
        bufferedBytes += copy.length;
        void pumpWrites();
      },
      end() {
        if (done || endRequested) return;
        endRequested = true;
        void pumpWrites();
      },
      destroy() {
        if (done) return;
        // unkernel releases the handle as soon as both TCP FINs are acknowledged.
        // The QUIC writer can still be flushing the guest's last DATA and FIN.
        if (readEnded && endRequested) {
          detached = true;
          return;
        }
        finish(null, true);
      },
      pause() {
        paused = true;
      },
      resume() {
        if (!paused) return;
        paused = false;
        if (resumeWaiter) {
          const r = resumeWaiter;
          resumeWaiter = null;
          r();
        }
      },
      get buffered() {
        return bufferedBytes;
      },
    };
  }

  openUdpFlow(host: string, port: number, events: WispUdpFlowEvents): WispUdpFlow {
    const flowId = this.nextFlowId++;
    if (flowId >= 1 << 30) throw new RangeError("Flow ID exhausted");
    const entry: ActiveUdpFlow = { events, closed: false };
    this.udpFlows.set(flowId, entry);
    this.activeUdpFlows++;

    let ready = false;
    const queued: Uint8Array[] = [];

    const prefix = encodeVarint(flowId);
    const sendRaw = (data: Uint8Array) => {
      if (entry.closed || this.closed || data.length > 65507 || this.pendingPackets >= 64) return;
      let write: Promise<void>;
      if (data.length + prefix.length > (this.maxDatagramSize ?? 1200)) {
        if (!this.extensions.has(EXT_ID.UDP_DATA) || !this.ctrlWriter) return;
        const payload = new Uint8Array(data.length + 4);
        dataView(payload).setUint32(0, flowId, true);
        payload.set(data, 4);
        write = this.ctrlWriter.write(encodeControlFrame(CONTROL_MSG.UDP_DATA, payload));
      } else {
        const pkt = new Uint8Array(prefix.length + data.length);
        pkt.set(prefix);
        pkt.set(data, prefix.length);
        this.dgramWriter ??= this.transport.datagrams.writable.getWriter();
        write = this.dgramWriter.write(pkt);
      }
      this.bytesTx += data.length;
      this.pendingPackets++;
      void write.catch(() => {}).finally(() => { this.pendingPackets--; });
    };

    void (async () => {
      const timer = setTimeout(() => {
        this.closeUdpFlow(flowId, new Error("UDP bind timed out"));
        this.sendUdpClose(flowId);
      }, 10000);
      try {
        if (this.closed || !this.ctrlWriter) throw new Error("Control stream closed");
        const bind = encodeControlFrame(CONTROL_MSG.UDP_BIND, encodeUdpBindPayload(flowId, host, port));
        const bound = new Promise<void>((resolve, reject) => {
          this.pendingUdpBinds.set(flowId, { resolve, reject });
        });
        await Promise.all([bound, this.ctrlWriter.write(bind)]);
        if (entry.closed) return;
        ready = true;
        events.onOpen?.();
        for (const data of queued) sendRaw(data);
      } catch (err) {
        this.closeUdpFlow(flowId, toError(err));
      } finally {
        clearTimeout(timer);
        queued.length = 0;
      }
    })();

    return {
      flowId,
      send(data: Uint8Array) {
        if (entry.closed) return;
        if (!ready) {
          if (queued.length < 64 && data.length <= 65507) queued.push(new Uint8Array(data));
          return;
        }
        sendRaw(data);
      },
      close: () => {
        if (entry.closed) return;
        this.closeUdpFlow(flowId, null);
        this.sendUdpClose(flowId);
      },
    };
  }

  private sendUdpClose(flowId: number): void {
    if (this.ctrlWriter && !this.closed) {
      void this.ctrlWriter.write(encodeControlFrame(CONTROL_MSG.UDP_CLOSE, encodeUdpClosePayload(flowId))).catch(() => {});
    }
  }

  private closeUdpFlow(flowId: number, err: Error | null): void {
    const flow = this.udpFlows.get(flowId);
    if (!flow || flow.closed) return;
    flow.closed = true;
    this.pendingUdpBinds.get(flowId)?.reject(err ?? new Error("Flow closed"));
    this.pendingUdpBinds.delete(flowId);
    this.udpFlows.delete(flowId);
    this.activeUdpFlows = Math.max(0, this.activeUdpFlows - 1);
    flow.events.onClose(err);
  }

  close(): void {
    this.handleSessionClosed(null);
  }

  onClosed(cb: (err: Error | null) => void): void {
    if (this.closed) {
      cb(this.closeError);
      return;
    }
    this.closeListeners.push(cb);
  }

  private handleSessionClosed(err: Error | null): void {
    if (this.closed) return;
    this.closed = true;
    this.closeError = err;
    clearTimeout(this.probeTimer);
    this.abort.abort();
    try { this.transport.close({ closeCode: 0, reason: "session closed" }); } catch {}
    for (const finish of this.tcpClosers) finish(err ?? new Error("Session closed"));
    for (const [, pending] of this.pendingUdpBinds) {
      pending.reject(err ?? new Error("Session closed"));
    }
    this.pendingUdpBinds.clear();
    for (const [, flow] of this.udpFlows) {
      if (!flow.closed) {
        flow.closed = true;
        flow.events.onClose(err);
      }
    }
    this.udpFlows.clear();
    this.activeUdpFlows = 0;
    for (const cb of this.closeListeners) {
      cb(err);
    }
    this.closeListeners.length = 0;
  }
}
