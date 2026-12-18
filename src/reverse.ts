// SPDX-License-Identifier: MIT
import { EXT_ID, encodeWsPacket, utf8Decode } from "./protocol.ts";
import type { ReverseHandler, ReversePeer, ReverseSocket, WebTransportBidiStreamLike } from "./types.ts";

const valid = (s: string) => /^[a-zA-Z0-9_-]{1,64}$/.test(s);

// The family tag is outside the legacy ASCII tunnel ID alphabet.
function decodeOpen(bytes: Uint8Array) {
  let peer: ReversePeer | undefined;
  const family = bytes[0];
  if (family === 4 || family === 6) {
    const end = family === 4 ? 5 : 17;
    if (bytes.length < end + 3) return;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const ip = family === 4 ? bytes.subarray(1, end).join(".") :
      Array.from({ length: 8 }, (_, i) => view.getUint16(1 + i * 2).toString(16)).join(":");
    peer = { ip, port: view.getUint16(end) || undefined };
    bytes = bytes.subarray(end + 2);
  }
  if (!bytes.length || bytes.length > 64 || bytes.some((n) => n > 127)) return;
  const tunnel = utf8Decode(bytes);
  if (valid(tunnel)) return { tunnel, peer };
}

// An OPEN is the only data the server may send before ACCEPT. Header fields
// may span arbitrary QUIC reads. Never accept a destination from the relay.
async function readOpen(stream: WebTransportBidiStreamLike, signal: AbortSignal) {
  const reader = stream.readable.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", cancel, { once: true });
  const header = new Uint8Array(85);
  try {
    let n = 0;
    while (n < 2 || n < 2 + header[1]!) {
      const { value, done } = await reader.read();
      if (done || value.length + n > header.length) throw new Error("Invalid reverse OPEN");
      header.set(value, n);
      n += value.length;
    }
    const result = decodeOpen(header.subarray(2, n));
    if (header[0] !== EXT_ID.REVERSE || n !== 2 + header[1]! || !result)
      throw new Error("Invalid reverse OPEN");
    return result;
  } finally {
    signal.removeEventListener("abort", cancel);
    reader.releaseLock();
  }
}

async function serve(stream: WebTransportBidiStreamLike, open: ReverseHandler, parent: AbortSignal) {
  const abort = new AbortController();
  const signal = AbortSignal.any([parent, abort.signal]);
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(9500)]);
  let guest: ReverseSocket | undefined;
  let accepted = false;
  try {
    const { tunnel, peer } = await readOpen(stream, deadline);
    guest = await open(tunnel, deadline, peer);
    deadline.throwIfAborted();
    const writer = stream.writable.getWriter();
    try { await writer.write(Uint8Array.of(0)); } finally { writer.releaseLock(); }
    accepted = true;
    await Promise.all([
      stream.readable.pipeTo(guest.writable, { signal }),
      guest.readable.pipeTo(stream.writable, { signal }),
    ]);
  } catch {
    if (!accepted) {
      void stream.readable.cancel().catch(() => {});
      if (!stream.writable.locked) {
        const writer = stream.writable.getWriter();
        void writer.write(Uint8Array.of(1)).then(() => writer.close()).catch(() => {});
      }
    }
  } finally {
    abort.abort();
    await guest?.close().catch(() => {});
  }
}

export async function acceptWebTransport(
  incoming: ReadableStream<WebTransportBidiStreamLike>, open: ReverseHandler, signal: AbortSignal,
) {
  const reader = incoming.getReader();
  let active = 0;
  try {
    while (!signal.aborted) {
      const { value, done } = await reader.read();
      if (done) break;
      if (active >= 64) {
        void value.readable.cancel().catch(() => {});
        void value.writable.abort().catch(() => {});
        continue;
      }
      ++active;
      void serve(value, open, signal).finally(() => --active);
    }
  } finally {
    reader.releaseLock();
  }
}

const OPEN = 0, ACCEPT = 1, DATA = 2, FIN = 3, RESET = 4, CREDIT = 5;
const frame = (id: number, op: number, data?: Uint8Array) => {
  const payload = new Uint8Array(1 + (data?.length ?? 0));
  payload[0] = op;
  if (data) payload.set(data, 1);
  return encodeWsPacket(EXT_ID.REVERSE, id, payload);
};

interface Channel {
  abort: AbortController;
  guest?: ReverseSocket;
  writer?: WritableStreamDefaultWriter<Uint8Array>;
  credit?: () => void;
  writing?: boolean;
  inputDone?: boolean;
  outputDone?: boolean;
}

export class ReverseWebSocket {
  private channels = new Map<number, Channel>();
  private open: ReverseHandler;
  private send: (bytes: Uint8Array) => boolean;

  constructor(open: ReverseHandler, send: (bytes: Uint8Array) => boolean) {
    this.open = open;
    this.send = send;
  }

  private end(id: number, reset: boolean) {
    const ch = this.channels.get(id);
    if (!ch) return;
    this.channels.delete(id);
    if (reset) this.send(frame(id, RESET));
    ch.abort.abort();
    ch.credit?.();
    void ch.guest?.close().catch(() => {});
  }

  close() {
    for (const id of this.channels.keys()) this.end(id, false);
  }

  packet(id: number, msg: Uint8Array) {
    const op = msg[0];
    const ch = this.channels.get(id);
    if (!ch) {
      if (op !== OPEN) return;
      const request = decodeOpen(msg.subarray(1));
      if (!id || this.channels.size >= 64 || !request) {
        this.send(frame(id, RESET));
        return;
      }
      const fresh = { abort: new AbortController() };
      this.channels.set(id, fresh);
      void this.start(id, request.tunnel, fresh, request.peer).catch(() => { if (this.channels.get(id) === fresh) this.end(id, true); });
      return;
    }
    if (op === RESET) return this.end(id, false);
    if (op === CREDIT && msg.length === 1 && ch.credit) {
      ch.credit();
      ch.credit = undefined;
      return;
    }
    if (!ch.writer || ch.inputDone || ch.writing) return this.end(id, true);
    if (op === FIN && msg.length === 1) {
      ch.inputDone = true;
      void ch.writer.close().then(() => {
        if (ch.outputDone) this.end(id, false);
      }, () => this.end(id, true));
    } else if (op === DATA && msg.length >= 2 && msg.length <= 32769) {
      ch.writing = true;
      void ch.writer.write(msg.subarray(1)).then(() => {
        ch.writing = false;
        if (!ch.abort.signal.aborted && !this.send(frame(id, CREDIT))) this.end(id, true);
      }, () => this.end(id, true));
    } else this.end(id, true);
  }

  private async start(id: number, name: string, ch: Channel, peer?: ReversePeer) {
    const signal = ch.abort.signal;
    const deadline = AbortSignal.any([signal, AbortSignal.timeout(9500)]);
    const guest = await this.open(name, deadline, peer);
    if (deadline.aborted) {
      await guest.close();
      throw new Error("Reverse OPEN cancelled");
    }
    ch.guest = guest;
    ch.writer = guest.writable.getWriter();
    const reader = guest.readable.getReader();
    if (!this.send(frame(id, ACCEPT))) throw new Error("WebSocket closed");
    try {
      while (!signal.aborted) {
        const { value, done } = await reader.read();
        signal.throwIfAborted();
        if (done) {
          ch.outputDone = true;
          if (!this.send(frame(id, FIN))) throw new Error("WebSocket closed");
          if (ch.inputDone) this.end(id, false);
          return;
        }
        for (let i = 0; i < value.length; i += 32768) {
          const next = new Promise<void>((resolve) => { ch.credit = resolve; });
          if (!this.send(frame(id, DATA, value.subarray(i, i + 32768)))) throw new Error("WebSocket closed");
          await next;
          signal.throwIfAborted();
        }
      }
    } finally {
      reader.releaseLock();
    }
  }
}
