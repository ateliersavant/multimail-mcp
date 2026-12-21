/**
 * One-time download links for attachments.
 *
 * get_attachment_link stores a POINTER (which mailbox, which message, which part, for whom) under the hash of a random
 * token and returns `<origin>/download/<token>`. The first GET within five minutes takes the pointer (atomically, so a
 * link works exactly once), reads the message as that mailbox and streams the file from Gmail to the browser. The file
 * itself is never stored here: without Gmail, a link is worth nothing.
 *
 * The link is a bearer capability: whoever opens it first gets the file, without signing in. That is why it is short
 * lived, single use, unguessable (256 random bits, stored only as a SHA-256 hash), and re-checked at use: the person
 * it was made for must still be on the allowlist and the mailbox must still be configured.
 */
import type { Audit } from "./audit.js";
import { randomToken, sha256b64url } from "./auth/encoding.js";
import { isAllowedPrincipal } from "./auth/principals.js";
import { AttachmentError, PART_ID, attachmentByteStream, findAttachment } from "./gmail/attachments.js";
import { GmailApiError, type GmailClient } from "./gmail/client.js";
import { DelegationError } from "./gmail/delegation.js";
import type { RateLimiter } from "./guard/ratelimit.js";
import { STORE_NAME } from "./store/consistent-kv.js";
import type { OAuthStore } from "./store/oauth-store.js";
import type { TenantRegistry } from "./tenants/registry.js";

export const DOWNLOAD_PATH_PREFIX = "/download/";
export const DOWNLOAD_TTL_SECONDS = 300;
/** Requests to the download route per source address per hour. Guessing a token is hopeless anyway; this bounds the noise. */
export const DOWNLOAD_REQUESTS_PER_HOUR = 120;

/** What a link points at. Ids and addresses only, never content or a file name. */
export interface DownloadPointer {
  readonly account: string;
  readonly messageId: string;
  readonly partId: string;
  readonly principal: string;
  readonly clientId: string;
}

export interface DownloadLinks {
  /** Stores the pointer and returns the token for the URL. */
  create(pointer: DownloadPointer): Promise<string>;
  /** The pointer for a token, exactly once; null when unknown, expired or already used. */
  take(token: string): Promise<DownloadPointer | null>;
}

const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const key = async (token: string): Promise<string> => `multimail-dl:${await sha256b64url(token)}`;

function parsePointer(text: string | null): DownloadPointer | null {
  if (text === null) return null;
  try {
    const v = JSON.parse(text) as Record<string, unknown>;
    const { account, messageId, partId, principal, clientId } = v;
    if (typeof account === "string" && typeof messageId === "string" && typeof partId === "string" && typeof principal === "string" && typeof clientId === "string") return { account, messageId, partId, principal, clientId };
  } catch {
    return null;
  }
  return null;
}

export class DurableDownloadLinks implements DownloadLinks {
  constructor(private readonly namespace: DurableObjectNamespace<OAuthStore>) {}
  private stub(): DurableObjectStub<OAuthStore> {
    return this.namespace.get(this.namespace.idFromName(STORE_NAME));
  }
  async create(pointer: DownloadPointer): Promise<string> {
    const token = randomToken(32);
    await this.stub().put(await key(token), JSON.stringify(pointer), { expirationTtl: DOWNLOAD_TTL_SECONDS });
    return token;
  }
  async take(token: string): Promise<DownloadPointer | null> {
    if (!TOKEN.test(token)) return null;
    return parsePointer(await this.stub().take(await key(token)));
  }
}

/** Tests: the same semantics in memory, with an injectable clock. */
export class MemoryDownloadLinks implements DownloadLinks {
  private readonly entries = new Map<string, { readonly value: string; readonly expiresAt: number }>();
  constructor(private readonly now: () => number = () => Date.now()) {}
  async create(pointer: DownloadPointer): Promise<string> {
    const token = randomToken(32);
    this.entries.set(await key(token), { value: JSON.stringify(pointer), expiresAt: this.now() + DOWNLOAD_TTL_SECONDS * 1000 });
    return token;
  }
  async take(token: string): Promise<DownloadPointer | null> {
    if (!TOKEN.test(token)) return null;
    const k = await key(token);
    const e = this.entries.get(k);
    if (e === undefined) return null;
    this.entries.delete(k);
    return e.expiresAt <= this.now() ? null : parsePointer(e.value);
  }
}

export interface DownloadDeps {
  readonly links: DownloadLinks;
  readonly registry: TenantRegistry;
  readonly allowedPrincipals: ReadonlySet<string>;
  readonly gmail: GmailClient;
  readonly audit: Audit;
  readonly rateLimiter?: RateLimiter;
  readonly now?: () => number;
}

const SAFE_HEADERS: Readonly<Record<string, string>> = {
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "content-security-policy": "default-src 'none'; sandbox",
  "referrer-policy": "no-referrer",
  "x-robots-tag": "noindex, nofollow",
};

function plain(status: number, text: string, extra: Record<string, string> = {}): Response {
  return new Response(text, { status, headers: { ...SAFE_HEADERS, "content-type": "text/plain; charset=utf-8", ...extra } });
}

/** `attachment; filename="ascii"; filename*=UTF-8''…` for a name that safeFilename already cleaned. */
export function contentDisposition(filename: string): string {
  const ascii = filename.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_");
  const pct = encodeURIComponent(filename).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `attachment; filename="${ascii}"; filename*=UTF-8''${pct}`;
}

const GONE = "This download link is not valid: links work once and expire after five minutes. Ask for a new link.";

/** GET /download/<token>. Every refusal is the same 404, so a response never says whether a token once existed. */
export async function serveDownload(request: Request, deps: DownloadDeps): Promise<Response> {
  const started = (deps.now ?? Date.now)();
  const elapsed = (): number => (deps.now ?? Date.now)() - started;
  // Only GET takes the link: a HEAD or OPTIONS probe (link previews, scanners) must not use it up.
  if (request.method !== "GET") return plain(405, "Method not allowed.", { allow: "GET" });
  const token = new URL(request.url).pathname.slice(DOWNLOAD_PATH_PREFIX.length);
  const source = request.headers.get("cf-connecting-ip") ?? "unknown";

  const miss = async (errorCode: string, extra: Record<string, string> = {}): Promise<Response> => {
    await deps.audit.record({ tool: "download", outcome: "refused", errorCode, ...extra, durationMs: elapsed() });
    return plain(404, GONE);
  };

  if (deps.rateLimiter !== undefined) {
    const window = await deps.rateLimiter.hit(`download:${source}`, DOWNLOAD_REQUESTS_PER_HOUR, 3600);
    if (!window.allowed) return plain(429, "Too many downloads from this address. Try again later.", { "retry-after": String(window.retryAfterSeconds) });
  }
  if (!TOKEN.test(token)) return miss("link_invalid");
  const pointer = await deps.links.take(token);
  if (pointer === null) return miss("link_invalid");

  const who = { principal: pointer.principal, clientId: pointer.clientId };
  if (!isAllowedPrincipal(deps.allowedPrincipals, pointer.principal)) return miss("principal_not_allowed", who);
  const target = deps.registry.getMailbox(pointer.account);
  if (target === undefined || !PART_ID.test(pointer.partId)) return miss("unknown_account", who);
  const base = { tool: "download", tenant: target.tenant.id, account: target.mailbox.address, messageId: pointer.messageId, ...who };

  try {
    const msg = await deps.gmail.getMessage(target, pointer.messageId);
    const found = findAttachment(msg, pointer.partId, target.mailbox.address);
    const stream = await attachmentByteStream(deps.gmail, target, pointer.messageId, found);
    await deps.audit.record({ ...base, outcome: "ok", durationMs: elapsed() });
    // Always octet-stream, always "attachment": the browser saves the file and never renders it on this origin.
    return new Response(stream, { status: 200, headers: { ...SAFE_HEADERS, "content-type": "application/octet-stream", "content-disposition": contentDisposition(found.filename) } });
  } catch (e) {
    const code = e instanceof AttachmentError || e instanceof GmailApiError || e instanceof DelegationError ? e.code : "internal_error";
    await deps.audit.record({ ...base, outcome: "error", errorCode: code, durationMs: elapsed() });
    if (code === "internal_error") console.error(JSON.stringify({ download_exception: e instanceof Error ? e.name : typeof e }));
    return plain(502, "The file could not be fetched from the mailbox. The link has been used up; ask for a new one.");
  }
}
