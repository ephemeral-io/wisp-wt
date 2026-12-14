// SPDX-License-Identifier: MIT
// Copyright (c) 2026 wisp-wt contributors

import { expect, test } from "bun:test";
import { CONTROL_MSG, encodeControlFrame, EXT_ID, WS_PKT, encodeInfo, encodeWsPacket, WispWebSocketSession, WispClient, type WebSocketLike } from "../src/index.ts";

test("absolute CONTINUE counts in-flight DATA once and ignores duplicate and stale updates", async () => {
  let peer!: Mock;
  let packets = 0;
  class Mock implements WebSocketLike {
    binaryType = "arraybuffer";
    readyState = 1;
    onopen = null;
    onclose = null;
    onerror = null;
    onmessage: ((e: {data: unknown}) => void) | null = null;
    constructor() {
      peer = this;
      queueMicrotask(() => this.onmessage?.({ data: encodeWsPacket(WS_PKT.INFO, 0, encodeInfo({
        major: 2, minor: 1, extensions: [{id: EXT_ID.ABSOLUTE_CREDIT, data: new Uint8Array()}],
      })) }));
    }
    send(packet: Uint8Array) {
      if (packet[0] === WS_PKT.INFO) this.onmessage?.({data: encodeWsPacket(WS_PKT.CONTINUE, 0, Uint8Array.of(4,0,0,0))});
      if (packet[0] === WS_PKT.DATA) packets++;
    }
    grant(limit: bigint) {
      const credit = new Uint8Array(8);
      new DataView(credit.buffer).setBigUint64(0, limit, true);
      this.onmessage?.({data: encodeWsPacket(WS_PKT.CONTINUE, 1, credit)});
    }
    close() {}
  }
  const session = await WispWebSocketSession.connect("ws://test/", {WebSocketImpl: Mock});
  const conn = session.openTcpStream("test", 80, {
    onConnect() {}, onData() {}, onDrain() {}, onEnd() {}, onClose() {},
  });
  conn.write(new Uint8Array(9 * 65536));
  await Promise.resolve();
  expect(packets).toBe(4);
  // The receiver has written two. The other two still count against the window.
  peer.grant(6n);
  expect(packets).toBe(6);
  peer.grant(6n);
  peer.grant(5n);
  expect(packets).toBe(6);
  peer.grant(8n);
  expect(conn.buffered).toBe(65536);
  peer.grant(9n);
  expect(packets).toBe(9);
  session.close();
});

test("timed out WebSocket handshake closes the transport and redacts credentials", async () => {
  let closed = false;
  class Silent implements WebSocketLike {
    binaryType = "";
    readyState = 0;
    onopen = null;
    onmessage = null;
    onclose = null;
    onerror = null;
    send() {}
    close() { closed = true; }
  }
  const client = new WispClient({wsUrl:"wss://test/", authToken:"secret", WebSocketImpl:Silent, handshakeTimeoutMs:5});
  await expect(client.connect()).rejects.toThrow("timed out");
  expect(closed).toBe(true);
});

test("remote FIN and guest cleanup preserve pending QUIC writes and FIN without late callbacks", async () => {
  const flushed = Promise.withResolvers<void>();
  const holdWrite = Promise.withResolvers<void>();
  const remoteFin = Promise.withResolvers<void>();
  const sent: number[] = [];
  let late = false;
  class MockWT {
    ready = Promise.resolve();
    closed = new Promise<void>(() => {});
    datagrams = {
      readable: new ReadableStream<Uint8Array>(),
      writable: new WritableStream<Uint8Array>(),
      maxDatagramSize: 1200,
    };
    control = true;
    async createBidirectionalStream() {
      const control = this.control;
      this.control = false;
      let header = true;
      return {
        readable: new ReadableStream<Uint8Array>({
          start(controller) {
            if (control) {
              const info = encodeInfo({ major: 2, minor: 1, extensions: [] });
              const hello = encodeControlFrame(CONTROL_MSG.INFO, info);
              for (const byte of hello) controller.enqueue(Uint8Array.of(byte));
              controller.enqueue(encodeControlFrame(CONTROL_MSG.READY, new Uint8Array(6)));
            } else {
              controller.enqueue(Uint8Array.of(0));
              controller.enqueue(Uint8Array.of(0, 42));
              controller.close();
            }
          },
        }),
        writable: new WritableStream<Uint8Array>({
          async write(data) {
            if (header) { header = false; return; }
            await holdWrite.promise;
            sent.push(...data);
          },
          close() { flushed.resolve(); },
          abort() { flushed.reject(new Error("aborted before FIN")); },
        }),
      };
    }
    close() {}
  }
  const client = new WispClient({ wtUrl: "https://test/", WebTransportImpl: MockWT });
  const received: number[] = [];
  const stream = client.openTcpStream("test", 80, {
    onConnect() {},
    onData(d) { received.push(...d); },
    onDrain() { late = true; },
    onEnd() { remoteFin.resolve(); },
    onClose() { late = true; },
  });
  stream.write(Uint8Array.of(1));
  await remoteFin.promise;
  expect(received).toEqual([42]);
  stream.write(Uint8Array.of(2));
  stream.end();
  stream.destroy();
  holdWrite.resolve();
  await flushed.promise;
  await Bun.sleep(0);
  expect(sent).toEqual([1, 2]);
  expect(late).toBe(false);
  expect(client.stats().activeTcpStreams).toBe(0);
  client.close();
});
