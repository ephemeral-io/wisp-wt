// SPDX-License-Identifier: MIT
import { expect, test } from "bun:test";
import {
  CONTROL_MSG, STREAM_KIND, WISP_CLOSE_REASON, WispClient, WispTransportStallError,
  encodeControlFrame, encodeInfo,
} from "../src/index.ts";

const interval = 30;
const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

// Keep the QUIC session open and acknowledge every write. Only the optional
// probe response distinguishes a slow upstream from a stuck transport.
function peer(status?: number) {
  const sent: number[] = [];
  class Transport {
    ready = Promise.resolve();
    closed = new Promise<void>(() => {});
    datagrams = {
      readable: new ReadableStream<Uint8Array>(),
      writable: new WritableStream<Uint8Array>(),
      maxDatagramSize: 1200,
    };
    async createBidirectionalStream() {
      let response!: ReadableStreamDefaultController<Uint8Array>;
      return {
        readable: new ReadableStream<Uint8Array>({ start(c) { response = c; } }),
        writable: new WritableStream<Uint8Array>({
          write(packet) {
            sent.push(packet[0]!);
            if (packet[0] === STREAM_KIND.CONTROL) {
              const info = encodeInfo({ major: 2, minor: 1, extensions: [] });
              response.enqueue(encodeControlFrame(CONTROL_MSG.INFO, info));
              response.enqueue(encodeControlFrame(CONTROL_MSG.READY, new Uint8Array(6)));
            } else if (packet[0] === STREAM_KIND.PROBE && status !== undefined) {
              response.enqueue(Uint8Array.of(status, 0));
              response.close();
            }
          },
        }),
      };
    }
    close() {}
  }
  const client = new WispClient({
    wtUrl: "https://test/", WebTransportImpl: Transport, mode: "webtransport-only", streamProbeMs: interval,
  });
  const slow = () => client.openTcpStream("example.com", 80, {
    onConnect() {}, onData() {}, onDrain() {}, onEnd() {}, onClose() {},
  });
  return { client, sent, slow };
}

test("silent concurrent opens share a single probe and retire only their own session", async () => {
  const { client, sent, slow } = peer();
  const session = await client.connect();
  const closed = Promise.withResolvers<Error | null>();
  session.onClosed(closed.resolve);
  slow();
  slow();
  expect(await closed.promise).toBeInstanceOf(WispTransportStallError);
  expect(sent).toEqual([STREAM_KIND.CONTROL, STREAM_KIND.TCP, STREAM_KIND.TCP, STREAM_KIND.PROBE]);
  expect(client.stats().status).toBe("closed");
  expect(session.activeTcpStreams).toBe(0);
  expect(await client.connect()).not.toBe(session);
  client.close();
});

for (const status of [0, WISP_CLOSE_REASON.INVALID_INFO, WISP_CLOSE_REASON.THROTTLED]) {
  test("a probe response preserves slow connections, status " + status, async () => {
    const { client, sent, slow } = peer(status);
    const session = await client.connect();
    const stream = slow();
    await wait(interval * 4);
    expect(sent).toEqual([STREAM_KIND.CONTROL, STREAM_KIND.TCP, STREAM_KIND.PROBE]);
    expect(await client.connect()).toBe(session);
    expect(session.activeTcpStreams).toBe(1);
    stream.destroy();
    client.close();
  });
}

test("idle, cancelled, and explicitly closed sessions do not send probes", async () => {
  const { client, sent, slow } = peer();
  await client.connect();
  slow().destroy();
  await wait(interval * 2);
  expect(client.stats().status).toBe("connected");
  slow();
  client.close();
  await wait(interval * 2);
  expect(sent).not.toContain(STREAM_KIND.PROBE);
});
