/**
 * Turns an attachment's bytes into text a model can read: plain-text formats as they are, HTML stripped, and Word,
 * Excel and PowerPoint files by pulling the text out of their XML. Everything is bounded and a cut is always flagged.
 * The result is untrusted data, exactly like a message body.
 */
import { decodeEntities, stripHtml } from "./render.js";
import { ZipError, listZip, readZipEntry, type ZipEntry } from "./zip.js";

/** Characters of extracted text returned to the model. */
export const MAX_ATTACHMENT_TEXT_CHARS = 50_000;
/** Decompressed XML read from one Office file, across all its parts. */
const MAX_OFFICE_XML_BYTES = 30_000_000;
const MAX_SLIDES = 300;
const MAX_SHEETS = 50;

export type AttachmentKind = "text" | "html" | "docx" | "xlsx" | "pptx" | "image" | "pdf" | "other";

const TEXT_MIMES: ReadonlySet<string> = new Set(["application/json", "application/xml", "application/csv", "application/x-yaml", "application/yaml", "application/x-ndjson", "application/rtf", "message/rfc822"]);
const TEXT_EXTENSIONS: ReadonlySet<string> = new Set(["txt", "md", "markdown", "csv", "tsv", "json", "xml", "yaml", "yml", "log", "ics", "vcf", "eml", "rtf", "ini", "conf", "srt", "vtt"]);
/** Only the formats every client can show; SVG is markup and is deliberately not treated as an image. */
export const IMAGE_MIMES: ReadonlySet<string> = new Set(["image/png", "image/jpeg", "image/gif", "image/webp"]);
const IMAGE_EXTENSIONS: Readonly<Record<string, string>> = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp" };
const OFFICE_MIMES: Readonly<Record<string, AttachmentKind>> = {
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
};

function extensionOf(filename: string): string {
  const m = /\.([A-Za-z0-9]{1,10})$/.exec(filename);
  return m?.[1]?.toLowerCase() ?? "";
}

/** What kind of file this is, from the declared type first and the file extension second (senders often say octet-stream). */
export function classifyAttachment(mimeType: string, filename: string): { readonly kind: AttachmentKind; readonly imageMime?: string } {
  const mime = mimeType.toLowerCase();
  const ext = extensionOf(filename);
  if (IMAGE_MIMES.has(mime)) return { kind: "image", imageMime: mime };
  if (mime === "application/pdf" || ext === "pdf") return { kind: "pdf" };
  const office = OFFICE_MIMES[mime];
  if (office !== undefined) return { kind: office };
  if (ext === "docx" || ext === "xlsx" || ext === "pptx") return { kind: ext };
  if (mime === "text/html" || ext === "html" || ext === "htm") return { kind: "html" };
  if (mime.startsWith("text/") || TEXT_MIMES.has(mime) || TEXT_EXTENSIONS.has(ext)) return { kind: "text" };
  const generic = mime === "application/octet-stream" || mime === "";
  const image = IMAGE_EXTENSIONS[ext];
  if (generic && image !== undefined) return { kind: "image", imageMime: image };
  return { kind: "other" };
}

export class DocumentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DocumentError";
  }
}

export interface ExtractedText {
  readonly text: string;
  readonly truncated: boolean;
  readonly originalChars: number;
}

function bounded(text: string, alreadyCut = false): ExtractedText {
  const truncated = alreadyCut || text.length > MAX_ATTACHMENT_TEXT_CHARS;
  return { text: text.length > MAX_ATTACHMENT_TEXT_CHARS ? text.slice(0, MAX_ATTACHMENT_TEXT_CHARS) : text, truncated, originalChars: text.length };
}

function decodeText(bytes: Uint8Array, charset: string | undefined): string {
  if (charset !== undefined) {
    try {
      return new TextDecoder(charset).decode(bytes);
    } catch {
      // unknown label: fall through to UTF-8
    }
  }
  return new TextDecoder("utf-8").decode(bytes);
}

/** Collects text until the budget is spent; `cut` records that something was left out. */
class Budget {
  private readonly parts: string[] = [];
  private used = 0;
  cut = false;
  constructor(private readonly max: number) {}
  get full(): boolean {
    return this.used >= this.max;
  }
  push(s: string): void {
    if (this.full) {
      if (s !== "") this.cut = true;
      return;
    }
    this.parts.push(s);
    this.used += s.length;
  }
  text(): string {
    return this.parts.join("");
  }
}

/** Twice the returned bound, so `originalChars` still says roughly how much there was. */
const COLLECT_CHARS = MAX_ATTACHMENT_TEXT_CHARS * 2;

class OfficeReader {
  private spent = 0;
  private readonly byName: ReadonlyMap<string, ZipEntry>;
  constructor(private readonly bytes: Uint8Array) {
    this.byName = new Map(listZip(bytes).map((e) => [e.name, e]));
  }
  /** Entry names matching `prefix<number>.xml`, in numeric order. */
  numbered(prefix: string, max: number): string[] {
    const found: { n: number; name: string }[] = [];
    for (const name of this.byName.keys()) {
      if (!name.startsWith(prefix) || !name.endsWith(".xml")) continue;
      const n = name.slice(prefix.length, -4);
      if (/^\d{1,6}$/.test(n)) found.push({ n: Number(n), name });
    }
    return found.sort((a, b) => a.n - b.n).slice(0, max).map((f) => f.name);
  }
  async xml(name: string): Promise<string | undefined> {
    const entry = this.byName.get(name);
    if (entry === undefined) return undefined;
    const data = await readZipEntry(this.bytes, entry, MAX_OFFICE_XML_BYTES - this.spent);
    this.spent += data.length;
    return new TextDecoder("utf-8").decode(data);
  }
}

/** Word: text runs, with paragraph ends, line breaks and tabs kept. */
function wordText(xml: string, out: Budget): void {
  const re = /<w:t(?:\s[^>]*)?>([^<]*)<\/w:t>|<\/w:p>|<w:br\b[^>]*\/>|<w:tab\b[^>]*\/>/g;
  for (let m = re.exec(xml); m !== null && !out.full; m = re.exec(xml)) {
    if (m[1] !== undefined) out.push(decodeEntities(m[1]));
    else if (m[0] === "</w:p>" || m[0].startsWith("<w:br")) out.push("\n");
    else out.push("\t");
  }
  if (out.full) out.cut = true;
}

/** PowerPoint (and any DrawingML): text runs with paragraph ends. */
function drawingText(xml: string, out: Budget): void {
  const re = /<a:t(?:\s[^>]*)?>([^<]*)<\/a:t>|<\/a:p>/g;
  for (let m = re.exec(xml); m !== null && !out.full; m = re.exec(xml)) {
    if (m[1] !== undefined) out.push(decodeEntities(m[1]));
    else out.push("\n");
  }
  if (out.full) out.cut = true;
}

function innerText(xml: string): string {
  let s = "";
  const re = /<t(?:\s[^>]*)?>([^<]*)<\/t>/g;
  for (let m = re.exec(xml); m !== null; m = re.exec(xml)) s += m[1] ?? "";
  return decodeEntities(s);
}

function sharedStrings(xml: string | undefined): string[] {
  if (xml === undefined) return [];
  const out: string[] = [];
  const re = /<si(?:\s[^>]*)?>([\s\S]*?)<\/si>/g;
  for (let m = re.exec(xml); m !== null && out.length < 200_000; m = re.exec(xml)) out.push(innerText(m[1] ?? ""));
  return out;
}

/** Excel: one line per row, cells separated by tabs. Shared strings are resolved; formulas show their cached value. */
function sheetText(xml: string, strings: readonly string[], out: Budget): void {
  const rows = /<row\b[^>]*>([\s\S]*?)<\/row>/g;
  for (let r = rows.exec(xml); r !== null && !out.full; r = rows.exec(xml)) {
    const cells: string[] = [];
    const cell = /<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g;
    const row = r[1] ?? "";
    for (let c = cell.exec(row); c !== null; c = cell.exec(row)) {
      const attrs = c[1] ?? "";
      const inner = c[2] ?? "";
      const type = /\bt="([a-zA-Z]{1,12})"/.exec(attrs)?.[1];
      const v = /<v(?:\s[^>]*)?>([^<]*)<\/v>/.exec(inner)?.[1];
      if (type === "s") cells.push(v !== undefined && /^\d{1,7}$/.test(v) ? (strings[Number(v)] ?? "") : "");
      else if (type === "inlineStr") cells.push(innerText(inner));
      else cells.push(v !== undefined ? decodeEntities(v) : "");
    }
    out.push(`${cells.join("\t").replace(/[\r\n]+/g, " ")}\n`);
  }
  if (out.full) out.cut = true;
}

async function officeText(kind: "docx" | "xlsx" | "pptx", bytes: Uint8Array): Promise<ExtractedText> {
  try {
    const zip = new OfficeReader(bytes);
    const out = new Budget(COLLECT_CHARS);
    if (kind === "docx") {
      const xml = await zip.xml("word/document.xml");
      if (xml === undefined) throw new DocumentError("This does not look like a Word document (no document part inside).");
      wordText(xml, out);
    } else if (kind === "pptx") {
      const slides = zip.numbered("ppt/slides/slide", MAX_SLIDES);
      if (slides.length === 0) throw new DocumentError("This does not look like a PowerPoint file (no slides inside).");
      for (const [i, name] of slides.entries()) {
        if (out.full) {
          out.cut = true;
          break;
        }
        out.push(`--- Slide ${i + 1} ---\n`);
        drawingText((await zip.xml(name)) ?? "", out);
        out.push("\n");
      }
    } else {
      const sheets = zip.numbered("xl/worksheets/sheet", MAX_SHEETS);
      if (sheets.length === 0) throw new DocumentError("This does not look like an Excel workbook (no sheets inside).");
      const strings = sharedStrings(await zip.xml("xl/sharedStrings.xml"));
      for (const [i, name] of sheets.entries()) {
        if (out.full) {
          out.cut = true;
          break;
        }
        out.push(`--- Sheet ${i + 1} ---\n`);
        sheetText((await zip.xml(name)) ?? "", strings, out);
        out.push("\n");
      }
    }
    return bounded(out.text().replace(/\n{3,}/g, "\n\n").trim(), out.cut);
  } catch (e) {
    if (e instanceof DocumentError) throw e;
    if (e instanceof ZipError) throw new DocumentError(`The file could not be opened: ${e.message}.`);
    throw e;
  }
}

/** Text for the kinds that have any. Throws DocumentError when the file is damaged or not what it claims to be. */
export async function extractText(kind: "text" | "html" | "docx" | "xlsx" | "pptx", bytes: Uint8Array, charset: string | undefined): Promise<ExtractedText> {
  if (kind === "text") return bounded(decodeText(bytes, charset).replace(/\r\n?/g, "\n"));
  if (kind === "html") return bounded(stripHtml(decodeText(bytes, charset)));
  return officeText(kind, bytes);
}
