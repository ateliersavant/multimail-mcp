/**
 * Gmail answers `messages.attachments.get` with JSON: `{ "size": n, "data": "<base64url>" }`. A 25 MB attachment is a
 * 33 MB JSON string; parsing it whole would hold three copies in memory. This turns the response body into the file's
 * bytes as they arrive, holding one network chunk at a time. Nothing is stored and nothing is logged.
 *
 * Rule 6: a response that ends before the closing quote of `data`, or that never contains a `data` string, is an
 * error on the stream, never a short file.
 */

export class AttachmentStreamError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AttachmentStreamError";
  }
}

function decodeQuads(b64url: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(b64url)) throw new AttachmentStreamError("attachment data is not base64url");
  const bin = atob(b64url.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** The decoded bytes of the `data` string in a Gmail attachment response body. */
export function attachmentDataStream(body: ReadableStream<Uint8Array>): ReadableStream<Uint8Array> {
  const text = new TextDecoder();
  let state: "seek" | "data" | "done" = "seek";
  let pending = "";

  const feed = (controller: TransformStreamDefaultController<Uint8Array>, chunk: string): void => {
    pending += chunk;
    if (state === "seek") {
      // `"data"` with its quotes can only be the key: every other value in this response is a number or base64url.
      const m = /"data"\s*:\s*"/.exec(pending);
      if (m === null) {
        if (pending.length > 64) pending = pending.slice(-64);
        return;
      }
      pending = pending.slice(m.index + m[0].length);
      state = "data";
    }
    if (state === "data") {
      const end = pending.indexOf('"');
      const available = end < 0 ? pending : pending.slice(0, end);
      // Gmail may pad; padding only ever sits at the very end (and a chunk can end between it and the closing quote).
      const clean = available.replace(/=+$/, "");
      const whole = end < 0 ? clean.length - (clean.length % 4) : clean.length;
      if (whole > 0) {
        const piece = clean.slice(0, whole);
        if (piece.length % 4 === 1) throw new AttachmentStreamError("attachment data has an impossible length");
        const bytes = decodeQuads(piece);
        if (bytes.length > 0) controller.enqueue(bytes);
      }
      if (end < 0) pending = clean.slice(whole);
      else {
        pending = "";
        state = "done";
      }
    }
  };

  return body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        if (state === "done") return;
        feed(controller, text.decode(chunk, { stream: true }));
      },
      flush(controller) {
        if (state !== "done") feed(controller, text.decode());
        if (state !== "done") throw new AttachmentStreamError("the attachment response ended before the file did");
      },
    }),
  );
}

export class TooLargeError extends Error {
  constructor(readonly maxBytes: number) {
    super(`larger than ${maxBytes} bytes`);
    this.name = "TooLargeError";
  }
}

/** Reads a whole stream into memory, refusing (and cancelling the stream) past `maxBytes`. */
export async function collectBytes(stream: ReadableStream<Uint8Array>, maxBytes: number): Promise<Uint8Array<ArrayBuffer>> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new TooLargeError(maxBytes);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(new ArrayBuffer(total));
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}
