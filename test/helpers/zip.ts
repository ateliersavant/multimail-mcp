/** Builds small ZIP archives (and Office files, which are ZIPs of XML) for tests. CRCs are left at zero: the reader under test does not check them. */
import { utf8 } from "../../src/auth/encoding.js";

export interface ZipInput {
  readonly name: string;
  readonly data: Uint8Array | string;
  /** Deflate the entry (default) or store it as is. */
  readonly store?: boolean;
  /** Mark the entry as encrypted (flag bit 0). */
  readonly encrypted?: boolean;
}

async function deflateRaw(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(new ArrayBuffer(data.length));
  copy.set(data);
  return new Uint8Array(await new Response(new Blob([copy]).stream().pipeThrough(new CompressionStream("deflate-raw"))).arrayBuffer());
}

export async function makeZip(inputs: readonly ZipInput[]): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  for (const input of inputs) {
    const raw = typeof input.data === "string" ? utf8(input.data) : input.data;
    const body = input.store === true ? raw : await deflateRaw(raw);
    const name = utf8(input.name);
    const flags = input.encrypted === true ? 1 : 0;
    const method = input.store === true ? 0 : 8;
    const local = new Uint8Array(30 + name.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, flags, true);
    lv.setUint16(8, method, true);
    lv.setUint32(18, body.length, true);
    lv.setUint32(22, raw.length, true);
    lv.setUint16(26, name.length, true);
    local.set(name, 30);
    const dir = new Uint8Array(46 + name.length);
    const dv = new DataView(dir.buffer);
    dv.setUint32(0, 0x02014b50, true);
    dv.setUint16(4, 20, true);
    dv.setUint16(6, 20, true);
    dv.setUint16(8, flags, true);
    dv.setUint16(10, method, true);
    dv.setUint32(20, body.length, true);
    dv.setUint32(24, raw.length, true);
    dv.setUint16(28, name.length, true);
    dv.setUint32(42, offset, true);
    dir.set(name, 46);
    chunks.push(local, body);
    central.push(dir);
    offset += local.length + body.length;
  }
  const dirSize = central.reduce((n, c) => n + c.length, 0);
  const end = new Uint8Array(22);
  const ev = new DataView(end.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, inputs.length, true);
  ev.setUint16(10, inputs.length, true);
  ev.setUint32(12, dirSize, true);
  ev.setUint32(16, offset, true);
  const all = [...chunks, ...central, end];
  const out = new Uint8Array(all.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of all) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

export const makeDocx = (paragraphs: readonly string[]): Promise<Uint8Array> =>
  makeZip([
    { name: "[Content_Types].xml", data: "<Types/>" },
    { name: "word/document.xml", data: `<?xml version="1.0"?><w:document><w:body>${paragraphs.map((p) => `<w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">${p}</w:t></w:r></w:p>`).join("")}</w:body></w:document>` },
  ]);

export const makePptx = (slides: readonly string[][]): Promise<Uint8Array> =>
  makeZip(slides.map((lines, i) => ({ name: `ppt/slides/slide${i + 1}.xml`, data: `<p:sld><p:cSld>${lines.map((l) => `<a:p><a:r><a:t>${l}</a:t></a:r></a:p>`).join("")}</p:cSld></p:sld>` })));

/** One sheet; string cells go through the shared-strings table like Excel writes them, numbers are inline. */
export function makeXlsx(rows: readonly (string | number)[][]): Promise<Uint8Array> {
  const strings: string[] = [];
  const sheet = rows
    .map((row, r) => `<row r="${r + 1}">${row.map((v, c) => {
      const ref = `${String.fromCharCode(65 + c)}${r + 1}`;
      if (typeof v === "number") return `<c r="${ref}"><v>${v}</v></c>`;
      let i = strings.indexOf(v);
      if (i < 0) i = strings.push(v) - 1;
      return `<c r="${ref}" t="s"><v>${i}</v></c>`;
    }).join("")}</row>`)
    .join("");
  return makeZip([
    { name: "xl/sharedStrings.xml", data: `<sst>${strings.map((s) => `<si><t>${s}</t></si>`).join("")}</sst>` },
    { name: "xl/worksheets/sheet1.xml", data: `<worksheet><sheetData>${sheet}</sheetData></worksheet>` },
  ]);
}
