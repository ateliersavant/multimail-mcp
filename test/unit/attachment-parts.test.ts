import { describe, expect, it } from "vitest";
import { b64urlEncode, utf8 } from "../../src/auth/encoding.js";
import { AttachmentStreamError, TooLargeError, attachmentDataStream, collectBytes } from "../../src/gmail/attachment-stream.js";
import { DocumentError, MAX_ATTACHMENT_TEXT_CHARS, classifyAttachment, extractText } from "../../src/gmail/documents.js";
import { MAX_ATTACHMENTS, MAX_ATTACHMENTS_TOTAL_BYTES, MimeError, buildMime, safeFilename, safeMimeType } from "../../src/gmail/mime.js";
import { ZipError, listZip, readZipEntry } from "../../src/gmail/zip.js";
import { contentDisposition } from "../../src/download.js";
import { parseRaw } from "../helpers/fake-gmail.js";
import { makeDocx, makePptx, makeXlsx, makeZip } from "../helpers/zip.js";

function chunked(text: string, size: number): ReadableStream<Uint8Array> {
  const bytes = utf8(text);
  return new ReadableStream({
    start(c) {
      for (let i = 0; i < bytes.length; i += size) c.enqueue(bytes.subarray(i, i + size));
      c.close();
    },
  });
}
const pattern = (n: number): Uint8Array => Uint8Array.from({ length: n }, (_, i) => (i * 7 + 3) % 256);

describe("attachmentDataStream: Gmail's JSON to bytes, as it arrives", () => {
  it("decodes the same bytes whatever the chunk size, key order, padding or length", async () => {
    for (const n of [0, 1, 2, 3, 4, 5, 1000, 4099]) {
      const bytes = pattern(n);
      const data = b64urlEncode(bytes);
      const padded = data + "=".repeat((4 - (data.length % 4)) % 4);
      const bodies = [`{"size": ${n}, "data": "${data}"}`, `{\n  "data":"${padded}",\n  "size": ${n}\n}`, `{"attachmentId":"ANGjdata_-x","size":${n},"data" : "${data}"}`];
      for (const body of bodies) {
        for (const size of [1, 3, 7, 64, 100_000]) {
          const got = await collectBytes(attachmentDataStream(chunked(body, size)), 10_000);
          expect([...got], `${n} bytes, chunks of ${size}`).toEqual([...bytes]);
        }
      }
    }
  });

  it("rule 6: a response that stops inside the file, or has no data at all, is an error and never a short file", async () => {
    const body = `{"size": 300, "data": "${b64urlEncode(pattern(300))}"}`;
    await expect(collectBytes(attachmentDataStream(chunked(body.slice(0, 200), 50)), 10_000)).rejects.toThrow(AttachmentStreamError);
    await expect(collectBytes(attachmentDataStream(chunked('{"size": 3}', 4)), 10_000)).rejects.toThrow(AttachmentStreamError);
    await expect(collectBytes(attachmentDataStream(chunked('{"data": "ab*d"}', 50)), 10_000)).rejects.toThrow(AttachmentStreamError);
  });

  it("collectBytes refuses past its limit instead of holding the rest", async () => {
    const body = `{"data": "${b64urlEncode(pattern(5000))}"}`;
    await expect(collectBytes(attachmentDataStream(chunked(body, 512)), 4999)).rejects.toThrow(TooLargeError);
    expect((await collectBytes(attachmentDataStream(chunked(body, 512)), 5000)).length).toBe(5000);
  });
});

describe("zip reader on hostile input", () => {
  it("reads stored and deflated entries", async () => {
    const zip = await makeZip([{ name: "a.txt", data: "stored", store: true }, { name: "dir/b.txt", data: "deflated ".repeat(100) }]);
    const entries = listZip(zip);
    expect(entries.map((e) => e.name)).toEqual(["a.txt", "dir/b.txt"]);
    expect(new TextDecoder().decode(await readZipEntry(zip, entries[0]!, 100))).toBe("stored");
    expect(new TextDecoder().decode(await readZipEntry(zip, entries[1]!, 10_000))).toBe("deflated ".repeat(100));
  });

  it("stops a zip bomb at the byte budget, counted on the way out", async () => {
    const zip = await makeZip([{ name: "bomb.xml", data: new Uint8Array(5_000_000) }]);
    expect(zip.length).toBeLessThan(20_000);
    await expect(readZipEntry(zip, listZip(zip)[0]!, 100_000)).rejects.toThrow(ZipError);
  });

  it("refuses garbage, truncated archives, encrypted entries and offsets outside the file", async () => {
    expect(() => listZip(utf8("this is not a zip file at all, just text"))).toThrow(ZipError);
    const zip = await makeZip([{ name: "a.txt", data: "hello" }, { name: "secret.txt", data: "x", encrypted: true }]);
    await expect(readZipEntry(zip, listZip(zip)[1]!, 100)).rejects.toThrow(/password/);
    expect(() => listZip(zip.subarray(0, zip.length - 30))).toThrow(ZipError);
    await expect(readZipEntry(zip, { ...listZip(zip)[0]!, localHeaderOffset: zip.length + 10 }, 100)).rejects.toThrow(ZipError);
    await expect(readZipEntry(zip, { ...listZip(zip)[0]!, compressedSize: zip.length * 2 }, 100)).rejects.toThrow(ZipError);
  });
});

describe("document text", () => {
  it("classifies by declared type first, then by extension; SVG and unknown files are not readable", () => {
    expect(classifyAttachment("application/octet-stream", "Report.DOCX").kind).toBe("docx");
    expect(classifyAttachment("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "x").kind).toBe("xlsx");
    expect(classifyAttachment("application/pdf", "x").kind).toBe("pdf");
    expect(classifyAttachment("application/octet-stream", "scan.pdf").kind).toBe("pdf");
    expect(classifyAttachment("image/png", "x.bin")).toEqual({ kind: "image", imageMime: "image/png" });
    expect(classifyAttachment("application/octet-stream", "photo.JPG")).toEqual({ kind: "image", imageMime: "image/jpeg" });
    expect(classifyAttachment("image/svg+xml", "logo.svg").kind).toBe("other");
    expect(classifyAttachment("text/csv", "a").kind).toBe("text");
    expect(classifyAttachment("text/html", "a").kind).toBe("html");
    expect(classifyAttachment("application/zip", "a.zip").kind).toBe("other");
    expect(classifyAttachment("application/x-msdownload", "a.exe").kind).toBe("other");
  });

  it("extracts Word paragraphs, Excel rows and PowerPoint slides, decoding entities", async () => {
    expect((await extractText("docx", await makeDocx(["Dear Ada,", "Terms &amp; conditions &lt;apply&gt;."]), undefined)).text).toBe("Dear Ada,\nTerms & conditions <apply>.");
    expect((await extractText("xlsx", await makeXlsx([["Item", "Price"], ["Paper &amp; ink", 12.5]]), undefined)).text).toBe("--- Sheet 1 ---\nItem\tPrice\nPaper & ink\t12.5");
    expect((await extractText("pptx", await makePptx([["Title"], ["Second", "Point"]]), undefined)).text).toBe("--- Slide 1 ---\nTitle\n\n--- Slide 2 ---\nSecond\nPoint");
  });

  it("strips HTML files like HTML bodies, honours a charset, and flags a cut", async () => {
    const html = await extractText("html", utf8('<p>Hello</p><script>steal()</script><div style="display:none">x</div>'), undefined);
    expect(html.text).toContain("Hello");
    expect(html.text).not.toContain("steal");
    expect(html.text).not.toContain("<");
    expect((await extractText("text", Uint8Array.from([0x63, 0x61, 0x66, 0xe9]), "iso-8859-1")).text).toBe("café");
    const long = await extractText("text", utf8("x".repeat(MAX_ATTACHMENT_TEXT_CHARS + 10)), undefined);
    expect(long).toMatchObject({ truncated: true, originalChars: MAX_ATTACHMENT_TEXT_CHARS + 10 });
    expect(long.text.length).toBe(MAX_ATTACHMENT_TEXT_CHARS);
    const big = await extractText("docx", await makeDocx(Array.from({ length: 3000 }, () => "y".repeat(100))), undefined);
    expect(big.truncated).toBe(true);
    expect(big.text.length).toBe(MAX_ATTACHMENT_TEXT_CHARS);
  });

  it("fails loudly on a file that is not what its name says", async () => {
    await expect(extractText("docx", utf8("plain text named .docx"), undefined)).rejects.toThrow(DocumentError);
    await expect(extractText("docx", await makeXlsx([["a"]]), undefined)).rejects.toThrow(/Word/);
    await expect(extractText("xlsx", await makeZip([{ name: "xl/worksheets/sheet1.xml", data: new Uint8Array(40_000_000) }]), undefined)).rejects.toThrow(DocumentError);
  });
});

describe("file names and types that came from an email", () => {
  it("makes a name safe for a header and a disk, keeping the extension", () => {
    expect(safeFilename("invoice-1042.pdf")).toBe("invoice-1042.pdf");
    expect(safeFilename("inv\u202Efdp.exe")).toBe("invfdp.exe"); // right-to-left override removed
    expect(safeFilename("a\r\nBcc: x@evil.test")).toBe("aBcc_ x@evil.test");
    expect(safeFilename("../../etc/passwd")).toBe("_.._etc_passwd");
    expect(safeFilename('C:\\x\\"q".txt')).toBe("C__x__q_.txt");
    expect(safeFilename("")).toBe("attachment");
    expect(safeFilename("...")).toBe("attachment");
    expect(safeFilename("\ud83d")).toBe("attachment"); // a lone surrogate
    const long = safeFilename(`${"é".repeat(200)}.docx`);
    expect(utf8(long).length).toBeLessThanOrEqual(120);
    expect(long.endsWith(".docx")).toBe(true);
    expect(safeFilename(safeFilename("x\u200b.pdf"))).toBe("x.pdf");
  });

  it("keeps only plain type/subtype values", () => {
    expect(safeMimeType("Application/PDF")).toBe("application/pdf");
    expect(safeMimeType('text/plain; name="x"\r\nBcc: a@b.test')).toBe("application/octet-stream");
    expect(safeMimeType("multipart/mixed")).toBe("application/octet-stream");
    expect(safeMimeType("message/rfc822")).toBe("application/octet-stream");
    expect(safeMimeType(undefined)).toBe("application/octet-stream");
  });

  it("writes a download header that cannot be broken out of", () => {
    expect(contentDisposition("rapport été.pdf")).toBe("attachment; filename=\"rapport _t_.pdf\"; filename*=UTF-8''rapport%20%C3%A9t%C3%A9.pdf");
    expect(contentDisposition("a'b(c).txt")).toBe("attachment; filename=\"a'b(c).txt\"; filename*=UTF-8''a%27b%28c%29.txt");
  });
});

describe("buildMime with attachments", () => {
  const base = { from: { address: "ada@example-studio.test" }, to: ["bill@vendor.test"], subject: "Files", text: "See attached." };

  it("builds multipart/mixed: the same text body first, then each file byte for byte, every line within limits", () => {
    const bytes = pattern(70_000);
    const mime = buildMime({ ...base, attachments: [{ filename: "data.bin", mimeType: "application/octet-stream", bytes }, { filename: "résumé été.txt", mimeType: "text/plain", bytes: utf8("héllo"), charset: "UTF-8" }] });
    expect(/^[\x00-\x7f]*$/.test(mime)).toBe(true);
    expect(mime.split("\r\n").every((l) => l.length <= 998)).toBe(true);
    expect(mime.replace(/\r\n/g, "").includes("\n")).toBe(false);
    const p = parseRaw(b64urlEncode(utf8(mime)));
    expect(p.text).toBe("See attached.");
    expect(p.attachments?.map((a) => [a.filename, a.mimeType])).toEqual([["data.bin", "application/octet-stream"], ["résumé été.txt", "text/plain"]]);
    expect([...(p.attachments?.[0]?.bytes ?? [])]).toEqual([...bytes]);
    expect(new TextDecoder().decode(p.attachments?.[1]?.bytes)).toBe("héllo");
    expect(p.attachments?.[1]?.head).toContain("charset=UTF-8");
    expect(p.headers.find((h) => h.name === "Content-Type")?.value).toMatch(/^multipart\/mixed; boundary="=_mm_[A-Za-z0-9_-]{24}"$/);
  });

  it("without attachments the message is the single text part it always was", () => {
    const mime = buildMime({ ...base, attachments: [] });
    expect(mime).toContain("Content-Type: text/plain; charset=UTF-8");
    expect(mime).not.toContain("multipart");
  });

  it("refuses too many files, too many bytes, and names or types that were not made safe first", () => {
    const one = { filename: "a.txt", mimeType: "text/plain", bytes: utf8("x") };
    expect(() => buildMime({ ...base, attachments: Array.from({ length: MAX_ATTACHMENTS + 1 }, () => one) })).toThrow(/At most 10 attachments/);
    const half = new Uint8Array(MAX_ATTACHMENTS_TOTAL_BYTES / 2 + 1);
    expect(() => buildMime({ ...base, attachments: [{ ...one, bytes: half }, { ...one, bytes: half }] })).toThrow(MimeError);
    expect(() => buildMime({ ...base, attachments: [{ ...one, filename: "a\r\nBcc: x@evil.test" }] })).toThrow(MimeError);
    expect(() => buildMime({ ...base, attachments: [{ ...one, mimeType: "text/plain\r\nX: y" }] })).toThrow(MimeError);
  });
});
