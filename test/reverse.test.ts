// SPDX-License-Identifier: MIT
import { test } from "node:test";
import assert from "node:assert/strict";
import { acceptWebTransport, ReverseWebSocket } from "../src/reverse.ts";
import type { ReverseHandler } from "../src/types.ts";

const id = new TextEncoder().encode("test-route");
const source = [4, 203, 0, 113, 42, 0x12, 0x34];

const v6 = [6, 0x20, 1, 13, 184, ...Array(11).fill(0), 66, 0x12, 0x34];

test("reverse WSS delivers peer metadata separately and rejects malformed OPEN", () => {
  const calls: unknown[] = [];
  const handler: ReverseHandler = async (name, _signal, peer) => {
    calls.push([name, peer]);
    throw Error("refused");
  };
  const ws = new ReverseWebSocket(handler, () => true);
  ws.packet(1, Uint8Array.of(0, ...source, ...id));
  ws.packet(2, Uint8Array.of(0, ...id));
  ws.packet(3, Uint8Array.of(0, ...source));
  ws.packet(4, Uint8Array.of(0, ...source, 47, ...id));
  ws.packet(5, Uint8Array.of(0, 6, ...id));
  ws.packet(6, Uint8Array.of(0, ...source.slice(0, 5), 0, 0, ...id));
  ws.packet(7, Uint8Array.of(0, ...v6, ...id));
  assert.deepEqual(calls, [
    ["test-route", { ip: "203.0.113.42", port: 4660 }],
    ["test-route", undefined],
    ["test-route", { ip: "203.0.113.42", port: undefined }],
    ["test-route", { ip: "2001:db8:0:0:0:0:0:42", port: 4660 }],
  ]);
  ws.close();
});

for (const [addr, ip] of [[source, "203.0.113.42"], [v6, "2001:db8:0:0:0:0:0:42"]] as const)
test("reverse WT parses a fragmented OPEN for " + ip, async () => {
  const result = Promise.withResolvers<unknown>();
  const incoming = new ReadableStream({
    start(c) {
      c.enqueue({
        readable: new ReadableStream({
          start(r) {
            for (const b of [0x14, addr.length + id.length, ...addr, ...id]) r.enqueue(Uint8Array.of(b));
            r.close();
          },
        }),
        writable: new WritableStream(),
      });
      c.close();
    },
  });
  await acceptWebTransport(incoming, async (name, _signal, peer) => {
    result.resolve([name, peer]);
    throw Error("refused");
  }, new AbortController().signal);
  assert.deepEqual(await result.promise, ["test-route", { ip, port: 4660 }]);
});
