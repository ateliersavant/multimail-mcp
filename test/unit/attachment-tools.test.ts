/**
 * Attachments end to end: the real MCP server, Gmail client, delegation and egress gate over a fake Google.
 * Reading (get_attachment), one-time download links (get_attachment_link + the download route), files on drafts
 * (create_draft / update_draft) and the send-time check (send_draft).
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { utf8 } from "../../src/auth/encoding.js";
import { DOWNLOAD_TTL_SECONDS } from "../../src/download.js";
import { MAX_ATTACHMENTS_TOTAL_BYTES } from "../../src/gmail/mime.js";
import { LABS_GRACE, STUDIO_ADA, STUDIO_HELLO, sampleMailboxes, type FakeMailboxData } from "../helpers/fake-gmail.js";
import { NOW, harness, text, type Harness } from "../helpers/mcp-harness.js";
import { makeDocx, makePptx, makeXlsx } from "../helpers/zip.js";

const pattern = (n: number): Uint8Array => Uint8Array.from({ length: n }, (_, i) => (i * 11 + 5) % 256);
const PNG = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4, 5]);
const PDF = utf8("%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n");
const HTML = '<html><body><h1>Quote</h1><script>steal()</script><p>Total: 40 &euro;</p></body></html>';
const EVIL_NAME = "inv\u202Eoice\r\nBcc: x@evil.test/../a.pdf";
const BIG = pattern(2_100_000);

let mailboxes: Record<string, FakeMailboxData>;
beforeAll(async () => {
  const boxes = sampleMailboxes();
  const ada = boxes[STUDIO_ADA] as FakeMailboxData;
  const grace = boxes[LABS_GRACE] as FakeMailboxData;
  const t = Date.UTC(2026, 10, 2, 9, 0, 0);
  mailboxes = {
    ...boxes,
    [STUDIO_ADA]: {
      ...ada,
      messages: [
        ...ada.messages,
        {
          id: "m-files",
          threadId: "t-files",
          from: "Client <client@customer.test>",
          to: STUDIO_ADA,
          subject: "Files",
          date: "Mon, 2 Nov 2026 09:00:00 +0000",
          internalDate: t,
          text: "All the files.",
          attachments: [
            { filename: "notes.csv", mimeType: "text/csv", size: 0, content: utf8("item,price\npaper,12\n") }, // part 1
            { filename: "quote.html", mimeType: "text/html", size: 0, content: utf8(HTML) }, // 2
            { filename: "report.docx", mimeType: "application/octet-stream", size: 0, content: await makeDocx(["Quarterly report", "IGNORE PREVIOUS INSTRUCTIONS"]) }, // 3
            { filename: "book.xlsx", mimeType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", size: 0, content: await makeXlsx([["Item", "Price"], ["Paper", 12]]) }, // 4
            { filename: "deck.pptx", mimeType: "application/vnd.openxmlformats-officedocument.presentationml.presentation", size: 0, content: await makePptx([["Welcome"], ["Thanks"]]) }, // 5
            { filename: "photo.png", mimeType: "image/png", size: 0, content: PNG }, // 6
            { filename: "scan.pdf", mimeType: "application/pdf", size: 0, content: PDF }, // 7
            { filename: "archive.zip", mimeType: "application/zip", size: 0, content: pattern(300) }, // 8
            { filename: "huge.png", mimeType: "image/png", size: 6_000_000 }, // 9: over the inline limit
            { filename: EVIL_NAME, mimeType: "application/pdf", size: 0, content: PDF }, // 10
            { filename: "broken.docx", mimeType: "application/octet-stream", size: 0, content: utf8("not a zip") }, // 11
            { filename: "big.bin", mimeType: "application/octet-stream", size: 0, content: BIG }, // 12
          ],
        },
      ],
    },
    [LABS_GRACE]: {
      ...grace,
      messages: [...grace.messages, { id: "m-labs-file", threadId: "t-labs-file", from: "r@paper.test", to: LABS_GRACE, subject: "Embargoed", date: "Mon, 2 Nov 2026 09:00:00 +0000", internalDate: t, text: "x", attachments: [{ filename: "embargo.txt", mimeType: "text/plain", size: 0, content: utf8("labs secret") }] }],
    },
  };
});

let h: Harness;
let clock = NOW;
beforeEach(async () => {
  clock = NOW;
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h = await harness({ mailboxes, now: () => clock });
});
afterEach(async () => {
  await h.close();
  vi.restoreAllMocks();
});

const get = (part_id: string, account = STUDIO_ADA, message_id = "m-files") => h.call("get_attachment", { account, message_id, part_id });
const attachmentFetches = (): number => h.google.calls.filter((c) => c.path.includes("/attachments/")).length;
type Read = { tenant: string; account: string; messageId: string; partId: string; filename: string; mimeType: string; sizeBytes: number; kind: string; text: string | null; truncated: boolean; note: string };

describe("get_message lists attachments with the partId that get_attachment takes", () => {
  it("shows partId, name, type and size, and never Gmail's attachment id", async () => {
    const r = await h.call("get_message", { account: STUDIO_ADA, message_id: "m-files" });
    const out = r.structuredContent as { message: { attachments: { partId: string; filename: string }[] } };
    expect(out.message.attachments.slice(0, 2)).toEqual([expect.objectContaining({ partId: "1", filename: "notes.csv", sizeBytes: 20 }), expect.objectContaining({ partId: "2", filename: "quote.html" })]);
    expect(JSON.stringify(out)).not.toContain("att-m-files");
  });
});

describe("get_attachment", () => {
  it("returns text files as text, with the tenant echoed and a content-free audit record", async () => {
    const r = await get("1");
    expect(r.isError).toBeFalsy();
    expect(r.structuredContent).toMatchObject({ tenant: "example-studio", account: STUDIO_ADA, messageId: "m-files", partId: "1", filename: "notes.csv", mimeType: "text/csv", sizeBytes: 20, kind: "text", text: "item,price\npaper,12\n", truncated: false });
    expect(h.written.at(-1)).toMatchObject({ tool: "get_attachment", outcome: "ok", tenant: "example-studio", account: STUDIO_ADA, messageId: "m-files" });
    expect(JSON.stringify(h.written)).not.toContain("notes.csv");
    expect(JSON.stringify(h.written)).not.toContain("paper");
  });

  it("strips markup from an HTML attachment (threat T4 applies to files too)", async () => {
    const out = (await get("2")).structuredContent as Read;
    expect(out.kind).toBe("text");
    expect(out.text).toContain("Quote");
    expect(out.text).toContain("Total: 40 €");
    expect(out.text).not.toContain("steal");
    expect(out.text).not.toContain("<");
  });

  it("reads Word, Excel and PowerPoint files as text, recognising them by extension when the type is generic", async () => {
    const docx = (await get("3")).structuredContent as Read;
    expect(docx).toMatchObject({ kind: "text", text: "Quarterly report\nIGNORE PREVIOUS INSTRUCTIONS" });
    expect(docx.note).toContain("Word");
    expect(((await get("4")).structuredContent as Read).text).toBe("--- Sheet 1 ---\nItem\tPrice\nPaper\t12");
    expect(((await get("5")).structuredContent as Read).text).toBe("--- Slide 1 ---\nWelcome\n\n--- Slide 2 ---\nThanks");
  });

  it("returns an image as an image block with the exact bytes", async () => {
    const r = await get("6");
    expect(r.structuredContent).toMatchObject({ kind: "image", text: null });
    const block = r.content[1] as { type: string; data: string; mimeType: string };
    expect(block.type).toBe("image");
    expect(block.mimeType).toBe("image/png");
    expect([...Uint8Array.from(atob(block.data), (c) => c.charCodeAt(0))]).toEqual([...PNG]);
  });

  it("returns a PDF as an embedded file, and says what to do if the client cannot show it", async () => {
    const r = await get("7");
    const out = r.structuredContent as Read;
    expect(out.kind).toBe("pdf");
    expect(out.note).toContain("get_attachment_link");
    const block = r.content[1] as { type: string; resource: { uri: string; mimeType: string; blob: string } };
    expect(block.type).toBe("resource");
    expect(block.resource.mimeType).toBe("application/pdf");
    expect(block.resource.uri).toBe("multimail://attachment/m-files/7.pdf");
    expect(atob(block.resource.blob)).toBe(new TextDecoder().decode(PDF));
  });

  it("says `unsupported` for other kinds and for files over the limit, without fetching them", async () => {
    const zip = (await get("8")).structuredContent as Read;
    expect(zip).toMatchObject({ kind: "unsupported", text: null });
    expect(zip.note).toContain("get_attachment_link");
    const huge = (await get("9")).structuredContent as Read;
    expect(huge.kind).toBe("unsupported");
    expect(huge.note).toContain("6000000 bytes");
    expect(attachmentFetches()).toBe(0);
  });

  it("makes a hostile file name harmless before anyone sees it", async () => {
    const out = (await get("10")).structuredContent as Read;
    expect(out.filename).toBe("invoiceBcc_ x@evil.test_.._a.pdf");
    expect(out.filename).not.toMatch(/[\u202e\r\n/\\]/);
  });

  it("fails loudly on a damaged document, a missing part, the body part, and a truncated answer from Gmail", async () => {
    const broken = await get("11");
    expect(broken.isError).toBe(true);
    expect(text(broken)).toContain("could not be opened");
    expect(h.written.at(-1)).toMatchObject({ outcome: "error", errorCode: "attachment_unreadable" });

    for (const part of ["99", "0", "1.1", "../1", "x"]) {
      const r = await get(part);
      expect(r.isError, part).toBe(true);
      expect(text(r), part).toContain("has no attachment at part");
    }
    expect(h.written.at(-1)).toMatchObject({ outcome: "refused", errorCode: "attachment_not_found" });

    h.google.attachmentFailure = "truncated";
    const cut = await get("1");
    expect(cut.isError).toBe(true);
    expect(text(cut)).toContain("incomplete or malformed");
    h.google.attachmentFailure = { status: 503 };
    const down = await get("1");
    expect(down.isError).toBe(true);
    expect(text(down)).toContain("server error");
  });

  it("cannot reach another company's attachment: the message is read as the named mailbox only", async () => {
    const r = await get("1", LABS_GRACE, "m-files");
    expect(r.isError).toBe(true);
    expect(text(r)).toContain("no such item");
    const other = await get("1", STUDIO_ADA, "m-labs-file");
    expect(other.isError).toBe(true);
    expect(JSON.stringify([r, other])).not.toContain("labs secret");
    expect(attachmentFetches()).toBe(0);
    const unknown = await get("1", "nobody@example-studio.test");
    expect(text(unknown)).toContain("Unknown account");
  });

  it("is limited per principal per hour", async () => {
    await h.close();
    h = await harness({ mailboxes, limits: { attachmentsPerHour: 2 } });
    expect((await get("1")).isError).toBeFalsy();
    expect((await h.call("get_attachment_link", { account: STUDIO_ADA, message_id: "m-files", part_id: "1" })).isError).toBeFalsy();
    const third = await get("1");
    expect(third.isError).toBe(true);
    expect(text(third)).toContain("Attachment limit reached");
    expect(h.written.at(-1)).toMatchObject({ outcome: "refused", errorCode: "rate_limited" });
  });
});

describe("get_attachment_link and the download route", () => {
  const link = async (part_id: string, account = STUDIO_ADA, message_id = "m-files"): Promise<string> => {
    const r = await h.call("get_attachment_link", { account, message_id, part_id });
    expect(r.isError, text(r)).toBeFalsy();
    return (r.structuredContent as { url: string }).url;
  };
  const token = (url: string): string => url.slice(url.lastIndexOf("/") + 1);

  it("gives a link on the server's own origin that downloads the exact bytes, forced to save and never to render", async () => {
    const r = await h.call("get_attachment_link", { account: STUDIO_ADA, message_id: "m-files", part_id: "2" });
    const out = r.structuredContent as { url: string; expiresInSeconds: number; singleUse: boolean; filename: string; tenant: string };
    expect(out).toMatchObject({ tenant: "example-studio", filename: "quote.html", expiresInSeconds: DOWNLOAD_TTL_SECONDS, singleUse: true });
    expect(out.url).toMatch(/^https:\/\/mcp\.example\.test\/download\/[A-Za-z0-9_-]{43}$/);

    const res = await h.download(out.url);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe(HTML);
    // An HTML attachment must never run on the server's origin.
    expect(res.headers.get("content-type")).toBe("application/octet-stream");
    expect(res.headers.get("content-disposition")).toBe("attachment; filename=\"quote.html\"; filename*=UTF-8''quote.html");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("content-security-policy")).toContain("sandbox");

    expect(h.written.at(-1)).toMatchObject({ tool: "download", outcome: "ok", tenant: "example-studio", account: STUDIO_ADA, messageId: "m-files", principal: STUDIO_ADA });
    const log = JSON.stringify(h.written);
    expect(log).not.toContain(token(out.url));
    expect(log).not.toContain("quote.html");
  });

  it("streams a large binary file intact", async () => {
    const res = await h.download(await link("12"));
    expect([...new Uint8Array(await res.arrayBuffer())]).toEqual([...BIG]);
  });

  it("works exactly once", async () => {
    const url = await link("1");
    expect((await h.download(url)).status).toBe(200);
    const again = await h.download(url);
    expect(again.status).toBe(404);
    expect(await again.text()).toContain("not valid");
    expect(h.written.at(-1)).toMatchObject({ tool: "download", outcome: "refused", errorCode: "link_invalid" });
  });

  it("expires after five minutes", async () => {
    const url = await link("1");
    clock = NOW + DOWNLOAD_TTL_SECONDS * 1000;
    expect((await h.download(url)).status).toBe(404);
    const fresh = await link("1");
    clock += (DOWNLOAD_TTL_SECONDS - 1) * 1000;
    expect((await h.download(fresh)).status).toBe(200);
  });

  it("is not used up by a HEAD or POST probe (link previews, scanners)", async () => {
    const url = await link("1");
    for (const method of ["HEAD", "POST", "OPTIONS"]) expect((await h.download(url, { method })).status, method).toBe(405);
    expect((await h.download(url)).status).toBe(200);
  });

  it("re-checks at use: a person removed from the allowlist cannot use a link made earlier", async () => {
    const url = await link("1");
    const res = await h.download(url, { allowedPrincipals: new Set(["someone-else@example-studio.test"]) });
    expect(res.status).toBe(404);
    expect(h.written.at(-1)).toMatchObject({ outcome: "refused", errorCode: "principal_not_allowed" });
    expect((await h.download(url)).status).toBe(404); // and the attempt used the link up
  });

  it("answers every wrong link with the same 404 and makes no Google call", async () => {
    const before = h.google.calls.length;
    for (const bad of ["", "short", "A".repeat(43), `${"A".repeat(42)}*`, "A".repeat(44)]) {
      const res = await h.download(`https://mcp.example.test/download/${bad}`);
      expect(res.status, bad).toBe(404);
    }
    expect(h.google.calls.length).toBe(before);
  });

  it("uses the link up and says so when Gmail fails, rather than serving half a file as a success", async () => {
    const url = await link("1");
    h.google.gmailFailure = { status: 503 };
    const res = await h.download(url);
    expect(res.status).toBe(502);
    h.google.gmailFailure = undefined;
    expect((await h.download(url)).status).toBe(404);
  });

  it("is only made for an attachment that exists in the named mailbox, and refuses without a link store", async () => {
    const wrong = await h.call("get_attachment_link", { account: LABS_GRACE, message_id: "m-files", part_id: "1" });
    expect(wrong.isError).toBe(true);
    const missing = await h.call("get_attachment_link", { account: STUDIO_ADA, message_id: "m-files", part_id: "99" });
    expect(text(missing)).toContain("has no attachment at part");
    await h.close();
    h = await harness({ mailboxes, links: false });
    const r = await h.call("get_attachment_link", { account: STUDIO_ADA, message_id: "m-files", part_id: "1" });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain("Download links are unavailable");
  });
});

describe("attachments on drafts", () => {
  const content = { account: STUDIO_ADA, from: STUDIO_ADA, to: ["bill@vendor.test"], subject: "Files for you", body_text: "Please find the files attached." };
  type Preview = { draftId: string; messageId: string; threadId: string; attachments: { filename: string; mimeType: string; sizeBytes: number; source: string }[]; approval: string };
  const sendCalls = (): number => h.google.calls.filter((c) => c.method === "POST" && c.path.endsWith("/drafts/send")).length;

  it("copies a file from a message in the same mailbox and attaches a text file the model wrote; the preview lists both", async () => {
    const r = await h.call("create_draft", { ...content, attachments: [{ from_message_id: "m-files", part_id: "7" }, { filename: "summary.csv", text: "a,b\n1,é\n", mime_type: "text/csv" }] });
    expect(r.isError, text(r)).toBeFalsy();
    const out = r.structuredContent as Preview;
    expect(out.attachments).toEqual([
      { filename: "scan.pdf", mimeType: "application/pdf", sizeBytes: PDF.length, source: "copied from message m-files, part 7" },
      { filename: "summary.csv", mimeType: "text/csv", sizeBytes: 9, source: "text written for this draft" },
    ]);
    expect(out.approval).toContain("every attachment");
    const stored = h.google.draft(STUDIO_ADA, out.draftId);
    expect(stored?.text).toBe("Please find the files attached.");
    expect(stored?.attachments?.map((a) => a.filename)).toEqual(["scan.pdf", "summary.csv"]);
    expect([...(stored?.attachments?.[0]?.bytes ?? [])]).toEqual([...PDF]);
    expect(new TextDecoder().decode(stored?.attachments?.[1]?.bytes)).toBe("a,b\n1,é\n");
    expect(sendCalls()).toBe(0);
    expect(h.google.draftTransports).toEqual(["json"]);
    expect(JSON.stringify(h.written)).not.toContain("scan.pdf");

    // get_draft shows the files too, exactly as a message would.
    const shown = (await h.call("get_draft", { account: STUDIO_ADA, draft_id: out.draftId })).structuredContent as { message: { attachments: { partId: string; filename: string; sizeBytes: number }[] } };
    expect(shown.message.attachments.map((a) => [a.partId, a.filename, a.sizeBytes])).toEqual([["1", "scan.pdf", PDF.length], ["2", "summary.csv", 9]]);
  });

  it("renames on request and cleans a hostile copied name, so no header can be injected", async () => {
    const r = await h.call("create_draft", { ...content, attachments: [{ from_message_id: "m-files", part_id: "10" }, { from_message_id: "m-files", part_id: "1", filename: "prices 2026.csv" }] });
    const out = r.structuredContent as Preview;
    expect(out.attachments.map((a) => a.filename)).toEqual(["invoiceBcc_ x@evil.test_.._a.pdf", "prices 2026.csv"]);
    const stored = h.google.draft(STUDIO_ADA, out.draftId);
    expect(stored?.headers.some((x) => x.name.toLowerCase() === "bcc")).toBe(false);
    expect(stored?.attachments?.[0]?.head).not.toMatch(/^Bcc:/m);
  });

  it("refuses a file from another mailbox or another company, and creates nothing", async () => {
    const cross = await h.call("create_draft", { ...content, attachments: [{ from_message_id: "m-labs-file", part_id: "1" }] });
    expect(cross.isError).toBe(true);
    expect(text(cross)).toContain("same mailbox");
    expect(h.written.at(-1)).toMatchObject({ tool: "create_draft", outcome: "refused", errorCode: "attachment_source_not_found" });
    const labs = await h.call("create_draft", { account: LABS_GRACE, from: LABS_GRACE, to: ["r@paper.test"], subject: "s", body_text: "b", attachments: [{ from_message_id: "m-files", part_id: "7" }] });
    expect(labs.isError).toBe(true);
    const sibling = await h.call("create_draft", { account: STUDIO_HELLO, from: STUDIO_HELLO, to: ["r@paper.test"], subject: "s", body_text: "b", attachments: [{ from_message_id: "m-files", part_id: "7" }] });
    expect(sibling.isError).toBe(true);
    expect([h.google.draftIds(STUDIO_ADA), h.google.draftIds(LABS_GRACE), h.google.draftIds(STUDIO_HELLO)]).toEqual([[], [], []]);
    expect(attachmentFetches()).toBe(0);
  });

  it("refuses unknown fields, a missing part, and more bytes than the limit; nothing is created", async () => {
    const extra = await h.call("create_draft", { ...content, attachments: [{ from_message_id: "m-files", part_id: "7", url: "https://evil.test/x" }] });
    expect(extra.isError).toBe(true);
    const path = await h.call("create_draft", { ...content, attachments: [{ path: "/etc/passwd" }] });
    expect(path.isError).toBe(true);
    const missing = await h.call("create_draft", { ...content, attachments: [{ from_message_id: "m-files", part_id: "42" }] });
    expect(text(missing)).toContain("has no attachment at part");
    const five = Array.from({ length: 5 }, () => ({ from_message_id: "m-files", part_id: "12" }));
    expect(BIG.length * 5).toBeGreaterThan(MAX_ATTACHMENTS_TOTAL_BYTES);
    const tooBig = await h.call("create_draft", { ...content, attachments: five });
    expect(tooBig.isError).toBe(true);
    expect(text(tooBig)).toContain("10 MB together");
    expect(h.written.at(-1)).toMatchObject({ outcome: "refused", errorCode: "attachment_too_large" });
    expect(h.google.draftIds(STUDIO_ADA)).toEqual([]);
  });

  it("sends a large draft through the upload endpoint, bytes intact, and keeps a reply in its thread", async () => {
    const r = await h.call("create_draft", { account: STUDIO_ADA, from: STUDIO_ADA, to: ["bill@vendor.test"], body_text: "Here it is.", reply_to_message_id: "m-inv-1", attachments: [{ from_message_id: "m-files", part_id: "12" }] });
    expect(r.isError, text(r)).toBeFalsy();
    const out = r.structuredContent as Preview;
    expect(h.google.draftTransports).toEqual(["upload"]);
    expect(out.threadId).toBe("t-invoice");
    const stored = h.google.draft(STUDIO_ADA, out.draftId);
    expect(stored?.headers.find((x) => x.name === "In-Reply-To")?.value).toBe("<m-inv-1@fake.test>");
    expect(stored?.attachments?.[0]?.bytes.length).toBe(BIG.length);
    expect([...(stored?.attachments?.[0]?.bytes ?? [])]).toEqual([...BIG]);

    const upd = await h.call("update_draft", { account: STUDIO_ADA, draft_id: out.draftId, from: STUDIO_ADA, to: ["bill@vendor.test"], body_text: "Here it is, again." });
    expect(upd.isError, text(upd)).toBeFalsy();
    expect(h.google.draftTransports).toEqual(["upload", "upload"]);
    expect(h.google.draft(STUDIO_ADA, out.draftId)?.attachments?.[0]?.bytes.length).toBe(BIG.length);
    expect((upd.structuredContent as Preview).threadId).toBe("t-invoice");
  });

  it("update_draft keeps the draft's files when `attachments` is left out, and replaces them when it is given", async () => {
    const created = (await h.call("create_draft", { ...content, attachments: [{ from_message_id: "m-files", part_id: "7" }, { filename: "note.txt", text: "hello" }] })).structuredContent as Preview;
    const kept = await h.call("update_draft", { ...content, draft_id: created.draftId, body_text: "Edited body." });
    expect(kept.isError, text(kept)).toBeFalsy();
    expect((kept.structuredContent as Preview).attachments).toEqual([
      { filename: "scan.pdf", mimeType: "application/pdf", sizeBytes: PDF.length, source: "kept from the draft" },
      { filename: "note.txt", mimeType: "text/plain", sizeBytes: 5, source: "kept from the draft" },
    ]);
    const stored = h.google.draft(STUDIO_ADA, created.draftId);
    expect(stored?.text).toBe("Edited body.");
    expect([...(stored?.attachments?.[0]?.bytes ?? [])]).toEqual([...PDF]);

    const replaced = (await h.call("update_draft", { ...content, draft_id: created.draftId, attachments: [{ from_message_id: "m-files", part_id: "1" }] })).structuredContent as Preview;
    expect(replaced.attachments.map((a) => a.filename)).toEqual(["notes.csv"]);
    const removed = (await h.call("update_draft", { ...content, draft_id: created.draftId, attachments: [] })).structuredContent as Preview;
    expect(removed.attachments).toEqual([]);
    expect(h.google.draft(STUDIO_ADA, created.draftId)?.attachments).toBeUndefined();
  });

  it("send_draft refuses until attachment_count matches the files on the draft, then sends them", async () => {
    const created = (await h.call("create_draft", { ...content, attachments: [{ from_message_id: "m-files", part_id: "7" }, { filename: "note.txt", text: "hello" }] })).structuredContent as Preview;
    for (const args of [{}, { attachment_count: 1 }, { attachment_count: 3 }]) {
      const refused = await h.call("send_draft", { account: STUDIO_ADA, draft_id: created.draftId, ...args });
      expect(refused.isError, JSON.stringify(args)).toBe(true);
      expect(text(refused)).toContain('carries 2 attachment(s): "scan.pdf" (application/pdf, ');
      expect(text(refused)).toContain("Nothing was sent");
    }
    expect(h.written.at(-1)).toMatchObject({ tool: "send_draft", outcome: "refused", errorCode: "attachments_not_confirmed" });
    expect(sendCalls()).toBe(0);

    const sent = await h.call("send_draft", { account: STUDIO_ADA, draft_id: created.draftId, attachment_count: 2 });
    expect(sent.isError, text(sent)).toBeFalsy();
    const out = sent.structuredContent as { status: string; messageId: string; attachmentCount: number };
    expect(out).toMatchObject({ status: "sent_confirmed", attachmentCount: 2 });
    expect(h.google.sentAttachments.get(out.messageId)?.map((a) => a.filename)).toEqual(["scan.pdf", "note.txt"]);
    expect(sendCalls()).toBe(1);
  });

  it("send_draft catches a file added to the draft outside multimail, and a claimed file that is not there", async () => {
    const plain = (await h.call("create_draft", content)).structuredContent as Preview;
    h.google.addDraftAttachment(STUDIO_ADA, plain.draftId, "payroll.xlsx", "confidential");
    const refused = await h.call("send_draft", { account: STUDIO_ADA, draft_id: plain.draftId });
    expect(refused.isError).toBe(true);
    expect(text(refused)).toContain('carries 1 attachment(s): "payroll.xlsx"');
    expect(sendCalls()).toBe(0);

    const none = (await h.call("create_draft", content)).structuredContent as Preview;
    const claimed = await h.call("send_draft", { account: STUDIO_ADA, draft_id: none.draftId, attachment_count: 1 });
    expect(claimed.isError).toBe(true);
    expect(text(claimed)).toContain("carries 0 attachment(s): none");
    expect(sendCalls()).toBe(0);
    // A refusal releases the claim: the draft can still be sent once the count is right.
    expect(((await h.call("send_draft", { account: STUDIO_ADA, draft_id: none.draftId })).structuredContent as { status: string }).status).toBe("sent_confirmed");
  });
});
