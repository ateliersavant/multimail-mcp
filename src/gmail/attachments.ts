/**
 * Finding one attachment in a message and getting its bytes. An attachment is named by the message id and the part's
 * position (`partId`), both stable; Gmail's own attachment ids change with every read, so the id used to fetch is
 * always taken from a read of the message made in the same call. Everything stays inside one mailbox: the message is
 * read as that mailbox, so a part of another company's mail can never be reached.
 */
import { b64urlDecode } from "../auth/encoding.js";
import type { ResolvedMailbox } from "../tenants/registry.js";
import { TooLargeError, collectBytes } from "./attachment-stream.js";
import type { GmailClient, GmailMessage, GmailPart } from "./client.js";
import { safeFilename, safeMimeType } from "./mime.js";
import { isAttachmentPart, partCharset } from "./render.js";

export type AttachmentErrorCode = "attachment_not_found" | "attachment_too_large" | "attachment_unreadable" | "attachment_unsupported";

export class AttachmentError extends Error {
  constructor(
    readonly code: AttachmentErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "AttachmentError";
  }
}

/** Gmail part ids: "" for a message that is itself the file, otherwise dotted numbers such as "1" or "0.2". */
export const PART_ID = /^(?:\d{1,3}(?:\.\d{1,3}){0,8})?$/;

export interface FoundAttachment {
  readonly part: GmailPart;
  readonly partId: string;
  /** Sanitised: safe to show, to put in a header and to save under. */
  readonly filename: string;
  readonly mimeType: string;
  readonly sizeBytes: number;
  readonly charset?: string;
}

function walk(part: GmailPart, partId: string, depth: number): GmailPart | undefined {
  if (depth > 20) return undefined;
  if (isAttachmentPart(part) || !(part.mimeType ?? "").toLowerCase().startsWith("multipart/")) return (part.partId ?? "") === partId ? part : undefined;
  for (const p of part.parts ?? []) {
    const hit = walk(p, partId, depth + 1);
    if (hit !== undefined) return hit;
  }
  return undefined;
}

/** The attachment at `partId` of a message just read. Body text parts are not attachments and are never returned. */
export function findAttachment(msg: GmailMessage, partId: string, account: string): FoundAttachment {
  const missing = (): AttachmentError => new AttachmentError("attachment_not_found", `Message ${msg.id} in ${account} has no attachment at part "${partId}". Use get_message to list its attachments and their partId values.`);
  if (!PART_ID.test(partId) || msg.payload === undefined) throw missing();
  const part = walk(msg.payload, partId, 0);
  if (part === undefined) throw missing();
  const mime = (part.mimeType ?? "").toLowerCase();
  // The body itself (a text part without a file name) is read with get_message, not here.
  if (!isAttachmentPart(part) && (mime === "text/plain" || mime === "text/html")) throw missing();
  const charset = partCharset(part);
  return {
    part,
    partId,
    filename: safeFilename(part.filename ?? ""),
    mimeType: safeMimeType(part.mimeType),
    sizeBytes: part.body?.size ?? 0,
    ...(charset !== undefined ? { charset } : {}),
  };
}

/** The attachment's bytes as a stream (for a download). Small parts that Gmail inlined in the message are decoded here. */
export async function attachmentByteStream(gmail: GmailClient, target: ResolvedMailbox, messageId: string, found: FoundAttachment): Promise<ReadableStream<Uint8Array>> {
  const body = found.part.body;
  if (body?.attachmentId !== undefined) return gmail.attachmentStream(target, messageId, body.attachmentId);
  if (typeof body?.data === "string") {
    let bytes: Uint8Array<ArrayBuffer>;
    try {
      bytes = b64urlDecode(body.data.replace(/=+$/, ""));
    } catch {
      throw new AttachmentError("attachment_unreadable", `The attachment at part "${found.partId}" of message ${messageId} could not be decoded.`);
    }
    return new Blob([bytes]).stream();
  }
  throw new AttachmentError("attachment_unreadable", `The attachment at part "${found.partId}" of message ${messageId} has no content.`);
}

/** The attachment's bytes in memory, refused past `maxBytes` (checked on the declared size first, then while reading). */
export async function attachmentBytes(gmail: GmailClient, target: ResolvedMailbox, messageId: string, found: FoundAttachment, maxBytes: number, tooLarge: (maxBytes: number) => string): Promise<Uint8Array<ArrayBuffer>> {
  if (found.sizeBytes > maxBytes) throw new AttachmentError("attachment_too_large", tooLarge(maxBytes));
  try {
    return await collectBytes(await attachmentByteStream(gmail, target, messageId, found), maxBytes);
  } catch (e) {
    if (e instanceof TooLargeError) throw new AttachmentError("attachment_too_large", tooLarge(maxBytes));
    throw e;
  }
}
