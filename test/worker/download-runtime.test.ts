import { describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import { sha256b64url } from "../../src/auth/encoding.js";
import { DurableDownloadLinks } from "../../src/download.js";
import { STORE_NAME } from "../../src/store/consistent-kv.js";

const ORIGIN = "https://mcp.example.test";
type Fetcher = { fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> };
const worker = (exports as unknown as { default: Fetcher }).default;
const pointer = { account: "ada@example-studio.test", messageId: "m-1", partId: "1", principal: "ada@example-studio.test", clientId: "c-1" };
const store = () => env.OAUTH_STORE.get(env.OAUTH_STORE.idFromName(STORE_NAME));

// The production link store over the production Durable Object, in workerd.
describe("DurableDownloadLinks on the Durable Object store", () => {
  it("gives a pointer back exactly once, and stores only the hash of the token", async () => {
    const links = new DurableDownloadLinks(env.OAUTH_STORE);
    const token = await links.create(pointer);
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const page = await store().list({ prefix: "multimail-dl:" });
    expect(page.keys.map((k) => k.name)).toContain(`multimail-dl:${await sha256b64url(token)}`);
    expect(JSON.stringify(page)).not.toContain(token);
    expect(page.keys.every((k) => k.expiration !== undefined && k.expiration <= Math.floor(Date.now() / 1000) + 300)).toBe(true);
    expect(await links.take(token)).toEqual(pointer);
    expect(await links.take(token)).toBeNull();
    expect(await links.take("not-a-token")).toBeNull();
  });

  it("lets exactly one of many concurrent takes through", async () => {
    const links = new DurableDownloadLinks(env.OAUTH_STORE);
    const token = await links.create(pointer);
    const results = await Promise.all(Array.from({ length: 12 }, () => links.take(token)));
    expect(results.filter((r) => r !== null)).toHaveLength(1);
  });

  it("treats an expired link as absent", async () => {
    const links = new DurableDownloadLinks(env.OAUTH_STORE);
    const token = await links.create(pointer);
    // Rewrite the row with an expiry in the past (the Durable Object reads the clock itself).
    await store().put(`multimail-dl:${await sha256b64url(token)}`, JSON.stringify(pointer), { expiration: Math.floor(Date.now() / 1000) - 1 });
    expect(await links.take(token)).toBeNull();
  });
});

describe("/download at the Worker entry", () => {
  it("answers without a bearer token: 404 for an unknown link, 405 for anything but GET, and never a sign-in challenge", async () => {
    const unknown = await worker.fetch(new Request(`${ORIGIN}/download/${"A".repeat(43)}`));
    expect(unknown.status).toBe(404);
    expect(unknown.headers.get("www-authenticate")).toBeNull();
    expect(unknown.headers.get("cache-control")).toBe("no-store");
    expect(unknown.headers.get("x-content-type-options")).toBe("nosniff");
    expect((await worker.fetch(new Request(`${ORIGIN}/download/${"A".repeat(43)}`, { method: "POST" }))).status).toBe(405);
    expect((await worker.fetch(new Request(`${ORIGIN}/download/`))).status).toBe(404);
  });

  it("takes a real link once; with no usable mailbox credentials the answer is an error, never a file, and the link is spent", async () => {
    const links = new DurableDownloadLinks(env.OAUTH_STORE);
    const token = await links.create(pointer);
    const first = await worker.fetch(new Request(`${ORIGIN}/download/${token}`));
    expect(first.status).toBe(502);
    expect(first.headers.get("content-disposition")).toBeNull();
    expect((await worker.fetch(new Request(`${ORIGIN}/download/${token}`))).status).toBe(404);
  });

  it("refuses a link whose principal is no longer allowed", async () => {
    const links = new DurableDownloadLinks(env.OAUTH_STORE);
    const token = await links.create({ ...pointer, principal: "left@example-studio.test" });
    expect((await worker.fetch(new Request(`${ORIGIN}/download/${token}`))).status).toBe(404);
  });
});
