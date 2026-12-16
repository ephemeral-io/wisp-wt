import { getGlobalCtor, toError, WISP_CLOSE_REASON, WispCloseError } from "./protocol.ts";
import type {
  WebTransportConstructor,
  WispClientOptions,
  WispConnectionStatus,
  WispSession,
  WispSessionSnapshot,
  WispTcpStream,
  WispTcpStreamEvents,
  WispTransportKind,
  WispTransportMode,
  WispUdpFlow,
  WispUdpFlowEvents,
} from "./types.ts";
import { WispWebSocketSession } from "./ws-session.ts";
import { WispWebTransportSession, WispTransportStallError } from "./wt-session.ts";

const DEFAULT_FALLBACK_DELAY_MS = 1500;
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
const DEFAULT_UDP_BLOCKED_CACHE_MS = 60_000;

function normalizeClientOptions(opts: WispClientOptions): WispClientOptions {
  if (!opts.endpoints && !opts.url && !opts.wtUrl && !opts.wsUrl) {
    throw new TypeError("WispClient requires at least one of `url`, `wtUrl`, or `wsUrl`");
  }
  if (!opts.url) {
    return { ...opts };
  }
  const parsed = new URL(opts.url);
  const isInsecure = parsed.protocol === "http:" || parsed.protocol === "ws:";
  const wtParsed = new URL(parsed.toString());
  wtParsed.protocol = "https:";
  const wsParsed = new URL(parsed.toString());
  wsParsed.protocol = isInsecure ? "ws:" : "wss:";
  return {
    ...opts,
    wtUrl: opts.wtUrl ?? wtParsed.toString(),
    wsUrl: opts.wsUrl ?? wsParsed.toString(),
  };
}

/**
 * High-level Wisp client with automatic HTTP/3 WebTransport and WebSocket
 * Happy-Eyeballs fallback, UDP-blocked caching, and Secretless Auth Proxy support.
 *
 * @example
 * ```ts
 * const client = new WispClient({ url: "https://relay.example.com/" });
 * const session = await client.connect();
 * ```
 */
export class WispClient {
  private opts: WispClientOptions;
  private session: WispSession | null = null;
  private connectPromise: Promise<WispSession> | null = null;
  private status: WispConnectionStatus = "idle";
  private transport: WispTransportKind | null = null;
  private fallbackReason: string | null = null;
  private handshakeMs: number | null = null;
  private udpBlockedUntil = 0;
  private generation = 0;
  private handshake: AbortController | null = null;

  constructor(opts: WispClientOptions) {
    this.opts = normalizeClientOptions(opts);
  }

  setMode(mode: WispTransportMode): void {
    if (this.opts.mode === mode) return;
    this.opts.mode = mode;
    this.udpBlockedUntil = 0;
    this.close();
  }

  updateOptions(patch: Partial<WispClientOptions>): void {
    const previous = { ...this.opts };
    if (patch.url !== undefined) {
      delete previous.wtUrl;
      delete previous.wsUrl;
    }
    this.opts = normalizeClientOptions({ ...previous, ...patch });
    this.udpBlockedUntil = 0;
    this.close();
  }

  stats(): WispSessionSnapshot {
    return {
      status: this.status,
      transport: this.transport,
      fallbackReason: this.fallbackReason,
      handshakeMs: this.handshakeMs,
      activeTcpStreams: this.session?.activeTcpStreams ?? 0,
      activeUdpFlows: this.session?.activeUdpFlows ?? 0,
      bytesTx: this.session?.bytesTx ?? 0,
      bytesRx: this.session?.bytesRx ?? 0,
      motd: this.session?.motd ?? null,
      maxDatagramSize: this.session?.maxDatagramSize ?? null,
      authProxyRoutes: this.session?.authProxyRoutes ?? [],
    };
  }

  private emitState(): void {
    this.opts.onStateChange?.(this.stats());
  }

  async connect(): Promise<WispSession> {
    if (this.session) return this.session;
    if (this.connectPromise) return this.connectPromise;

    const gen = this.generation;
    this.status = "connecting";
    const handshake = this.handshake = new AbortController();
    const promise = this.connectPromise = this.establishSession(handshake.signal).then(
      (sess) => {
        if (gen !== this.generation) {
          sess.close();
          throw new Error("WispClient closed during connect");
        }
        this.handshake = null;
        this.session = sess;
        this.status = "connected";
        this.transport = sess.kind;
        this.connectPromise = null;
        sess.onClosed((err) => {
          if (this.session === sess) {
            if (err instanceof WispTransportStallError) {
              this.udpBlockedUntil = Date.now() + (this.opts.udpBlockedCacheMs ?? DEFAULT_UDP_BLOCKED_CACHE_MS);
            }
            this.session = null;
            this.status = "closed";
            this.emitState();
          }
        });
        this.emitState();
        return sess;
      },
      (err) => {
        if (gen === this.generation) {
          this.connectPromise = null;
          this.handshake = null;
          this.status = "error";
          this.emitState();
        }
        throw err;
      },
    );
    this.emitState();
    return promise;
  }

  openTcpStream(host: string, port: number, events: WispTcpStreamEvents): WispTcpStream {
    return this.openStreamWithConnect((sess) => sess.openTcpStream(host, port, events), events);
  }

  openHttpProxy(routeId: string, events: WispTcpStreamEvents): WispTcpStream {
    return this.openStreamWithConnect((sess) => sess.openHttpProxy(routeId, events), events);
  }

  openStreamWithConnect(
    openOnSession: (sess: WispSession) => WispTcpStream,
    events: WispTcpStreamEvents,
  ): WispTcpStream {
    if (this.session) {
      return openOnSession(this.session);
    }

    let inner: WispTcpStream | null = null;
    let destroyed = false;
    let ended = false;
    let paused = false;
    const pendingWrites: Uint8Array[] = [];

    void this.connect().then((sess) => {
      if (destroyed) return;
      inner = openOnSession(sess);
      if (paused) inner.pause();
      for (const chunk of pendingWrites) {
        inner.write(chunk);
      }
      pendingWrites.length = 0;
      if (ended) inner.end();
    }).catch((err) => {
      if (!destroyed) {
        destroyed = true;
        events.onClose(toError(err));
      }
    });

    return {
      write(data: Uint8Array) {
        if (destroyed || ended || !data.length) return;
        if (inner) {
          inner.write(data);
        } else {
          pendingWrites.push(new Uint8Array(data));
        }
      },
      end() {
        if (destroyed || ended) return;
        ended = true;
        inner?.end();
      },
      destroy() {
        if (destroyed) return;
        destroyed = true;
        pendingWrites.length = 0;
        inner?.destroy();
      },
      pause() {
        paused = true;
        inner?.pause();
      },
      resume() {
        paused = false;
        inner?.resume();
      },
      get buffered() {
        if (inner) return inner.buffered;
        let total = 0;
        for (const c of pendingWrites) total += c.length;
        return total;
      },
    };
  }

  openUdpFlow(host: string, port: number, events: WispUdpFlowEvents): WispUdpFlow {
    if (this.session) {
      return this.session.openUdpFlow(host, port, events);
    }

    let inner: WispUdpFlow | null = null;
    let closed = false;
    const pending: Uint8Array[] = [];

    void this.connect().then((sess) => {
      if (closed) return;
      inner = sess.openUdpFlow(host, port, events);
      for (const d of pending) inner.send(d);
      pending.length = 0;
    }).catch((err) => {
      if (!closed) {
        closed = true;
        events.onClose(toError(err));
      }
    });

    return {
      get flowId() {
        return inner?.flowId ?? 0;
      },
      send(data: Uint8Array) {
        if (closed) return;
        if (inner) inner.send(data);
        else if (pending.length < 64 && data.length <= 65507) pending.push(new Uint8Array(data));
      },
      close() {
        if (closed) return;
        closed = true;
        pending.length = 0;
        inner?.close();
      },
    };
  }

  close(): void {
    this.generation += 1;
    this.handshake?.abort();
    this.handshake = null;
    const s = this.session;
    this.session = null;
    this.connectPromise = null;
    this.status = "closed";
    s?.close();
    this.emitState();
  }

  private resolveWsUrl(): string | undefined {
    if (this.opts.wsUrl) return this.opts.wsUrl;
    if (this.opts.wtUrl) {
      return this.opts.wtUrl.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:");
    }
    return undefined;
  }

  private hasWebTransport(): boolean {
    if (this.opts.WebTransportImpl) return true;
    return getGlobalCtor<WebTransportConstructor>("WebTransport") !== undefined;
  }

  protected async establishSession(signal: AbortSignal): Promise<WispSession> {
    const t0 = performance.now();
    const opts = this.opts.endpoints
      ? { ...this.opts, ...await this.opts.endpoints(signal) }
      : this.opts;
    signal.throwIfAborted();
    const mode = opts.mode ?? "auto";
    const wtUrl = opts.wtUrl;
    const wsUrl = opts.wsUrl ?? this.resolveWsUrl();
    const timeout = opts.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
    const delay = mode === "race" ? 0 : opts.fallbackDelayMs ?? DEFAULT_FALLBACK_DELAY_MS;
    const cached = mode === "auto" && Date.now() < this.udpBlockedUntil && wsUrl;
    const wsOnly = mode === "websocket-only" || (mode !== "webtransport-only" &&
      (!this.hasWebTransport() || !wtUrl || cached));
    const wtOnly = mode === "webtransport-only" || !wsUrl;
    const attempts = new AbortController();

    return new Promise<WispSession>((resolve, reject) => {
      let settled = false;
      let fallbackTimer: ReturnType<typeof setTimeout> | undefined;
      let wtError: Error | undefined;
      let wsError: Error | undefined;
      let wsStarted = false;
      const stop = () => {
        settled = true;
        clearTimeout(fallbackTimer);
        clearTimeout(timer);
        signal.removeEventListener("abort", cancel);
        // Each transport removes its abort listener once the handshake succeeds.
        attempts.abort();
      };
      const fail = (error: Error) => {
        if (settled) return;
        stop();
        reject(error);
      };
      const cancel = () => fail(new Error("WispClient closed during connect"));
      const timer = setTimeout(() => fail(new Error(`Wisp handshake timed out after ${timeout}ms`)), timeout);
      signal.addEventListener("abort", cancel, { once: true });

      const win = (session: WispSession, reason: string | null) => {
        if (settled) return session.close();
        stop();
        this.fallbackReason = reason;
        this.handshakeMs = Math.round(performance.now() - t0);
        if (session.kind === "websocket" && !wsOnly) {
          this.udpBlockedUntil = Date.now() + (opts.udpBlockedCacheMs ?? DEFAULT_UDP_BLOCKED_CACHE_MS);
        }
        resolve(session);
        opts.log?.(`[wisp-wt] connected via ${session.kind} (${this.handshakeMs} ms)`);
      };

      const checkFailed = () => {
        if (wtError && wsError) fail(new AggregateError([wtError, wsError], "Both Wisp transports failed"));
      };
      const startWs = (reason: string) => {
        if (settled || wsStarted) return;
        wsStarted = true;
        if (!wsUrl) return fail(new Error("wsUrl not configured"));
        WispWebSocketSession.connect(wsUrl, { ...opts, authToken: opts.wsAuthToken ?? opts.authToken }, attempts.signal).then(
          (session) => win(session, reason),
          (err) => {
            wsError = toError(err);
            if (wsOnly) fail(wsError);
            else checkFailed();
          },
        );
      };

      if (wsOnly) {
        startWs(mode === "websocket-only" ? "forced websocket-only" :
          cached ? "cached UDP/443 blocked" : !wtUrl ? "no wtUrl configured" : "WebTransport unsupported");
        return;
      }
      if (!wtUrl) return fail(new Error("wtUrl not configured"));
      if (!wtOnly) {
        fallbackTimer = setTimeout(() => startWs(`WebTransport exceeded ${delay}ms head-start`), delay);
      }
      WispWebTransportSession.connect(wtUrl, opts, attempts.signal).then(
        (session) => win(session, null),
        (err) => {
          if (settled) return;
          wtError = toError(err);
          const close = wtError instanceof WispCloseError ? wtError : wtError.cause;
          if (wtOnly || (close instanceof WispCloseError &&
            (close.reason === WISP_CLOSE_REASON.AUTH_REQUIRED ||
             close.reason === WISP_CLOSE_REASON.AUTH_INVALID_PASSWORD))) {
            return fail(wtError);
          }
          startWs(`WebTransport failed: ${wtError.message}`);
          checkFailed();
        },
      );
    });
  }
}
