/**
 * A guard for the web app you run: refuses attack requests, stops scanners and password guessing, and reports keys that
 * leak in responses. No dependencies; everything stays in your process, and it makes no network calls.
 *
 *   import { webguard } from "./pah-webguard.mjs";
 *   app.use(webguard());                                  // Express, Connect, Polka: before the routes
 *   http.createServer(webguard().node(handler));          // node:http
 *   export default { fetch: webguard().fetch(handler) };  // Hono, Bun, Deno: (Request, ...) => Response
 *   webguard({ mode: "observe" })                         // first run: report what it would refuse, refuse nothing
 *
 *   node pah-webguard.mjs --listen 8080 --to 3000         // in front of an app in any language (Go, PHP, Ruby, Java, ...)
 *
 * This is pah/webguard.py for JavaScript. Both read the same rules (webguard.json, written by scripts/build_webguard.py),
 * and tests/webguard_vectors.json holds the answers both must give. The Python file explains what is looked at and why.
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const RULES = JSON.parse(readFileSync(new URL("./webguard.json", import.meta.url), "utf8"));

/** A pattern written for Python's re (ASCII mode) as a RegExp that means the same: \s is six characters, "." all but \n, $ allows a last newline. */
export function pattern(source, flags = "") {
  let out = "", inClass = false;
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === "\\") {
      const next = source[++i];
      if (next === "s") out += inClass ? " \\t\\n\\r\\f\\v" : "[ \\t\\n\\r\\f\\v]";
      else if (next === "Z") out += "$";
      else if (next === "S") {
        if (inClass) throw new Error("\\S inside a class has no JavaScript spelling here");
        out += "[^ \\t\\n\\r\\f\\v]";
      } else out += c + next;
    } else {
      if (c === "[" && !inClass) inClass = true;
      else if (c === "]" && inClass) inClass = false;
      out += inClass ? c : c === "$" ? "(?=\\n?$)" : c === "." ? "[^\\n]" : c;
    }
  }
  return new RegExp(out, flags);
}

const any = (list) => pattern(list.map((p) => `(?:${p})`).join("|"));
const SECRET_FILE = any(RULES.secret_files), PRODUCT_PAGE = any(RULES.product_pages);
const SIGNS = [...RULES.signs];
const ALL = RULES.attacks.map(([name, source, needs, where, signs]) => ({ name, rx: pattern(source), needs, where, signs }));

/** { all: these rules, known: what likely() has found } */
const chosen = (which) => ({ all: ALL.filter(which), known: new Map() });

/** The rules that can match, by the signs that the text holds. This leaves out most of them before any is tried. */
function likely({ all, known }, text) {
  let held = 0;
  for (let i = 0; i < SIGNS.length; i++) if (text.includes(SIGNS[i])) held |= 1 << i;
  let found = known.get(held);
  if (!found) {
    const there = SIGNS.filter((_, i) => held & (1 << i));
    if (known.size > 1000) known.clear();
    known.set(held, (found = all.filter(({ signs }) => signs.every((some) => there.some((sign) => some.includes(sign))))));
  }
  return found;
}
const ATTACKS = chosen(() => true), BODY_ATTACKS = chosen((a) => !a.where);
const HEADER_ATTACKS = chosen((a) => RULES.header_classes.includes(a.name));
const COOKIE_ATTACKS = chosen((a) => RULES.cookie_classes.includes(a.name) && !a.where);
const XSS = chosen((a) => a.name === "xss");
const SCANNER = pattern(RULES.scanners, "i"), CRAWLER = pattern(RULES.crawlers, "i"), LOGIN = pattern(RULES.login);
const OPERATOR = pattern(RULES.keys), UPLOAD_NAME = pattern(RULES.upload_names), UPLOAD_PROGRAM = pattern(RULES.upload_programs);
const SECRET_FIELD = pattern(RULES.secret_fields, "i"), ATTACK_WORD = pattern(RULES.attack_words), PLAIN_WORD = pattern(RULES.plain_words), PLAIN_NAME = pattern(RULES.plain_names);
const SEARCH_FIELD = pattern(RULES.search_fields, "i"), HEADER_WORDS = Object.entries(RULES.header_words);

export const MAX_VALUE = 8192, MAX_BODY = 131_072; // characters judged at a time; bytes of a body that are read
const OVERLAP = 512, SUSPECTS = 400; // of two pieces of a long value; values that are judged one by one
const ENCODED = /[^\x20-\x7e]|[%\\&*]| {2}|0x/;
const PLAIN = /^[\w\-.,:@]*$/, SHORT_WORD = /^[\p{L}\p{N}]{1,9}$/u;
const SIGN = /[^\w \t\n\r\f\v]/g;
const ENTITY = /&(?:#x0{0,20}([0-9a-f]{1,6})|#0{0,20}(\d{1,7})|(lt|gt|quot|apos|amp|tab|newline|colon|lpar|rpar|sol|bsol|nbsp|excl|num|equals|grave));?/gi;
const NAMED = { lt: "<", gt: ">", quot: '"', apos: "'", amp: "&", tab: " ", newline: " ", colon: ":", lpar: "(", rpar: ")", sol: "/", bsol: "\\", nbsp: " ", excl: "!", num: "#", equals: "=", grave: "`" };
const UNICODE = /(?:%u|\\u)([0-9a-f]{4})|\\x([0-9a-f]{2})|\\u\{([0-9a-f]{1,6})\}/gi;
const PERCENT = /%([0-9a-f]{2})/gi;
const LIKE = { "\u24ea": "0", "\uff0e": ".", "\u2024": ".", "\u3002": ".", "\uff61": ".", "\uff1c": "<", "\uff1e": ">", "\uff07": "'", "\uff02": '"' };
for (const c of "\u2044\u2215\u2216\u29f5\u29f8\uff0f\uff3c\uefc8\uf025") LIKE[c] = "/";
for (let i = 0; i < 9; i++) LIKE[String.fromCharCode(0x2460 + i)] = String(i + 1);
for (const [c, as] of Object.entries(LIKE)) LIKE[Buffer.from(c).toString("latin1")] = as; // the same, read from percent escapes
const LOOKALIKE = new RegExp(Object.keys(LIKE).sort((a, b) => b.length - a.length).join("|"), "g");
const OVERLONG = /%(?:c0|e0%80|f0%80%80|f8%80%80%80|fc%80%80%80%80)%([a-b][0-9a-f]|[2-7][0-9a-f])|%c1%([89a-b][0-9a-f]|[1-7][0-9a-z])/gi;
const HEX = /0x(2e|2f|5c)/gi;
const COMMENT = /\/\*{1,3}!?\d{0,6}([^*]{0,200})\*{1,3}\//g;
const LINES = /[ \t\f\v]+|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\xa0]+/g;
const LINE_COMMENT = /(?:--|#)[^\n]*\n/g;
const SQL_WORD = /\b(?:select|union|sleep|drop|insert|delete|update|having|benchmark|waitfor)\b/;
const SPLIT_WORD = /\b(?:or|and|document|window|self|top|parent|alert|eval|exec|system|assert|passthru|gz\w{4,10}|replace)\b/; // what a comment is put behind
const NUMBER_HOST = /(?:[/\\@:]|^)((?:0x[0-9a-f]{1,8}|\d{1,11})(?:\.(?:0x[0-9a-f]{1,8}|\d{1,11})){0,3})\.?(?=[:/\\?#]|$)/g;
const METADATA = new Set(RULES.metadata.map((a) => a.split(".").reduce((sum, part) => sum * 256 + Number(part), 0)));

/** The text without these characters at its end. A pattern such as /[ .]+$/ would try every run of them in a long text. */
const trimEnd = (s, signs) => { let end = s.length; while (end && signs.includes(s[end - 1])) end--; return s.slice(0, end); };
const strip = (s) => trimEnd(s, " \t\r\n\f\v").replace(/^[ \t\r\n\f\v]+/, "");
const char = (code) => (code > 0 && code < 0x110000 && !(code >= 0xd800 && code < 0xe000) ? (code > 0xffff ? "\ue000" : String.fromCharCode(code)) : "");
/** One character for one character: Python counts an emoji once, JavaScript twice. */
const single = (s) => s.replace(/[\ud800-\udbff][\udc00-\udfff]/g, "\ue000");

function overlong(_, low, high) {
  if (low) {
    const code = parseInt(low, 16);
    return String.fromCharCode(code >= 0xa0 ? code & 0x7f : code);
  }
  return "189".includes(high[0]) ? "\\" : "/";
}

/** Percent and Unicode escapes (up to three layers), HTML entities and overlong UTF-8 read as the characters they mean. */
function decoded(s) {
  if (!ENCODED.test(s)) return s;
  for (let i = 0; i < 3; i++) {
    const before = s;
    if (s.includes("%")) s = s.replace(OVERLONG, overlong);
    if (s.includes("%") || s.includes("\\")) {
      s = s.replace(UNICODE, (_, a, b, c) => char(parseInt(a || b || c, 16)));
      s = s.replace(PERCENT, (_, a) => String.fromCharCode(parseInt(a, 16)));
    }
    if (s.includes("&")) s = s.replace(ENTITY, (_, hex, dec, name) => (name ? NAMED[name.toLowerCase()] : char(hex ? parseInt(hex, 16) : parseInt(dec, 10))));
    if (s === before) break;
  }
  if (s.includes("0x") || s.includes("0X")) s = s.replace(HEX, (_, a) => String.fromCharCode(parseInt(a, 16)));
  return s.replace(LOOKALIKE, (c) => LIKE[c]);
}

/** One spelling for the many an attack can have: decoded, comments opened, one blank for a run of white space, lower case. */
export function normalize(value) {
  let s = decoded(value);
  if (s.includes("/*")) s = s.replace(COMMENT, " $1 ");
  if (s.includes("\0")) s = s.replaceAll("\0", "");
  return s.replace(LINES, " ").replace(/[\r\n]{2,}/g, "\n").toLowerCase();
}

/** Decoded text as SQL reads it: comments and line breaks are white space, except the special ones that MySQL runs. */
function uncommented(s) {
  let out = "", at = 0;
  for (let start, end; (start = s.indexOf("/*", at)) >= 0 && (end = s.indexOf("*/", start + 2)) >= 0; at = end + 2) {
    out += s.slice(at, start) + (s[start + 2] === "!" ? ` ${s.slice(start + 3, end).replace(/^[0-9]+/, "")} ` : " ");
  }
  out += s.slice(at);
  const last = out.lastIndexOf("\n") + 1;
  return (out.slice(0, last).replace(LINE_COMMENT, " ") + out.slice(last)).replace(/[ \t\r\n\f\v]+/g, " ").toLowerCase();
}

/** Does an address in the text, however its numbers are written, lead to the service that hands out a cloud machine's keys? */
function toMetadata(text) {
  for (const [, host] of text.matchAll(NUMBER_HOST)) {
    const parts = host.split(".").map((p) => (p.startsWith("0x") ? parseInt(p, 16) : p[0] === "0" && p.length > 1 ? (/^[0-7]+$/.test(p) ? parseInt(p, 8) : NaN) : Number(p)));
    const last = parts.pop();
    if (Number.isNaN(last) || !parts.every((p) => p < 256) || last >= 256 ** (4 - parts.length)) continue;
    if (METADATA.has(parts.reduce((sum, p, i) => sum + p * 256 ** (3 - i), last))) return true;
  }
  return false;
}

function plain(value) {
  if (value.length < 10 && SHORT_WORD.test(value)) return true;
  if (!PLAIN.test(value)) return false;
  const low = value.toLowerCase();
  return !(PLAIN_WORD.test(low) || (low.includes(".") && PLAIN_NAME.test(low)));
}

function broken(rules, text, skip) {
  for (const { name, rx, needs } of rules) {
    if (skip.length && skip.includes(name)) continue;
    if (needs.length) {
      let found = false;
      for (const word of needs) if (text.includes(word)) { found = true; break; }
      if (!found) continue;
    }
    if (rx.test(text)) return name;
  }
  return null;
}

function judged(value, rules, first, last, skip) {
  let text = normalize(value);
  if (!first) text = `\x01${text}`; // a piece from the middle: its edges are not where the value begins or ends
  if (!last) text += "\x01";
  let found = broken(likely(rules, text), text, skip);
  if (found) return found;
  if (rules !== HEADER_ATTACKS && (value.includes("*") || value.includes("%2") || (text.includes("\n") && (text.includes("--") || text.includes("#"))))) {
    const again = SQL_WORD.test(text) ? ["sqli"] : decoded(value).includes("/*") && SPLIT_WORD.test(text) ? ["sqli", "xss", "command", "code"] : null;
    if (again) {
      text = uncommented(decoded(value));
      if ((found = broken(likely(rules, text).filter(({ name }) => again.includes(name)), text, skip))) return found;
    }
  }
  return rules !== COOKIE_ATTACKS && toMetadata(text) ? "ssrf" : null;
}

/** The class of attack a value holds, or null. Classes in `skip` are left out. */
export function attackIn(value, rules = ATTACKS, skip = []) {
  if (plain(value)) return null;
  if (value.length <= MAX_VALUE) return judged(value, rules, true, true, skip);
  for (let at = 0; at < value.length - OVERLAP; at += MAX_VALUE - OVERLAP) {
    const found = judged(value.slice(at, at + MAX_VALUE), rules, at === 0, at + MAX_VALUE >= value.length, skip);
    if (found) return found;
  }
  return null;
}

/** Long random characters, such as the encrypted reports of bot detectors, hold every short pattern sooner or later. */
const noise = (value) => value.length > 300 && 5 * (value.match(SIGN)?.length ?? 0) > value.length;

const GRAVE_PATH = pattern(RULES.grave_paths), TEXT_AFTER = /[ \t"'`)>\]},;][^\n]{0,40}[a-z]/, PLAYER = pattern(RULES.players, "gi");

/**
 * A log line or a line of code that mentions a path: `open() "/etc/nginx/a.conf" failed`. More words follow it, so no app that opens the
 * whole value finds a file there.
 */
function toldAbout(value) {
  if (value.split(" ", 4).length < 4) return false;
  const text = normalize(value);
  if (GRAVE_PATH.test(text)) return false;
  for (const line of text.split("\n")) {
    const last = Math.max(line.lastIndexOf("../"), line.lastIndexOf("..\\"), line.lastIndexOf("etc/"), line.lastIndexOf("etc\\"));
    if (last >= 0 && !TEXT_AFTER.test(line.slice(last + 3))) return false;
  }
  return true;
}

/**
 * [the class of attack, whether one was let pass because of the field it stands in]. quiet: a password, a token or a whole text, where quotes
 * and signs mean little. What is let pass does not hide what else the value holds.
 */
function foundIn(value, rules, quiet, left = []) {
  const text = rules === BODY_ATTACKS && value.includes("rame") ? value.replace(PLAYER, " ") : value; // a video in a page somebody writes
  const skip = [...left];
  let excused = false;
  for (let found; (found = attackIn(text, rules, skip)); skip.push(found)) {
    if (["sqli", "command", "template"].includes(found) && (quiet || noise(value)) && !ATTACK_WORD.test(normalize(value))) excused ||= quiet;
    else if (found !== "traversal" || rules !== BODY_ATTACKS || !toldAbout(value)) return [found, false];
  }
  return [null, excused];
}

const NAMES = ["code"]; // left out where people may write the name of a class or a function: a search box, a text, a path

/** What is wrong with the name of an uploaded file. */
function fileName(value) {
  const said = normalize(value);
  return UPLOAD_NAME.test(said) ? "traversal" : UPLOAD_PROGRAM.test(said) ? "upload" : null;
}

/** Remembers the answers for the texts seen last. */
function remembered(answer, size = 4096) {
  const known = new Map();
  return (text) => {
    let found = known.get(text);
    if (found === undefined) {
      if (known.size >= size) known.clear();
      known.set(text, (found = answer(text)));
    }
    return found;
  };
}

/** [a scanning tool, a search engine or link preview], by what it calls itself. */
const agent = remembered((userAgent) => [SCANNER.test(userAgent), CRAWLER.test(userAgent)]);

/** Cookies hold the tokens and JSON of many programs, so a match must come with a word people attack with. */
const cookieAttack = remembered((cookie) => {
  for (const part of cookie.split(";")) {
    const at = part.indexOf("="), value = at < 0 ? "" : strip(part.slice(at + 1)).replace(/^"+/, "").replace(/"+$/, "");
    for (const said of [strip(at < 0 ? part : part.slice(0, at)), value]) {
      const found = attackIn(said, COOKIE_ATTACKS);
      if (found && (!["sqli", "command"].includes(found) || ATTACK_WORD.test(normalize(said)))) return found;
    }
  }
  return (cookie.includes("<") || cookie.includes("%3")) && normalize(cookie).includes("<script") ? "xss" : null;
});

// ---------------------------------------------------------------------------------------------- what a request holds

const ORDINARY_PATH = /^(?:\/[\w\-~@+,=$!*]+(?:\.[\w\-~@+,=$!*]+)*)*\/?$/, ORIGIN = /^[a-z][a-z0-9+.-]{0,20}:\/\/[^/\\?#]*/i;
const before = (s, sign) => { const at = s.indexOf(sign); return at < 0 ? s : s.slice(0, at); };

/** [the path as a server would look it up, in lower case; does it climb out of the root?] */
export function resolve(path) {
  if (ORDINARY_PATH.test(path)) return [path.replace(/\/$/, "").toLowerCase() || "/", false];
  const text = normalize(path.replace(ORIGIN, "")).replaceAll("\\", "/").split(/[?#]/, 1)[0], out = [];
  let climbs = false;
  for (let part of text.split("/")) {
    part = strip(before(before(part, ";"), "::$"));
    if (part === "..") {
      climbs ||= !out.length;
      out.pop();
    } else if (part !== "" && part !== ".") out.push(trimEnd(part, ". ") || part);
  }
  return [`/${out.join("/")}`, climbs];
}

// in place of a field's name: the value is itself a name, the name of an uploaded file, or a whole body of no known form
const KEY = "\0key", FILE = "\0file", TEXT = "\0text";
const STRING = /"((?:[^"\\]+|\\[^])*)(?:"|\\?$)([ \t\n\r\f\v]{0,50}:)?|'((?:[^'\\]+|\\[^])*)(?:'|\\?$)([ \t\n\r\f\v]{0,50}:)?/g;
const ESCAPED = { b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
const FETCHES = /<!entity[ \t\n\r\f\v]{1,50}(?:%[ \t\n\r\f\v]{1,50})?[^ \t\n\r\f\v<>]{1,80}[ \t\n\r\f\v]{1,50}(?:system|public)\b[^>]{0,300}|<!doctype[ \t\n\r\f\v]{1,50}[^ \t\n\r\f\v<>[]{1,80}[ \t\n\r\f\v]{1,50}system\b[^>]{0,300}/i;
const JSON_REST = /^[ \t\n\r\f\v{}[\]:,\d.eE+\-truefalsnINity]*$/, FORM = /^[\w.[\]%+$-]{1,80}=/, HALF_A_NAME = /^[\w.[\]%+$-]{0,80}$/;
const BOUNDARY = /boundary="?([^";,\r\n]{1,200})/i;
// A part that every server takes for a file: a name, a file name that is not empty, and nothing that programs read in different ways
const VALUE = String.raw`=(?:"(?:[^"\\\r\n]|\\(?!")){0,1000}"|[^;"\\ \t\n\r\f\v]{1,1000})`, OTHERS = String.raw`(?:[ \t]{0,20};[ \t]{0,20}(?!filename=)[\w*-]{1,40}${VALUE}){0,8}`;
const UPLOAD = new RegExp(String.raw`^content-disposition[ \t]{0,20}:[ \t]{0,20}[\w-]{1,40}${OTHERS}[ \t]{0,20};[ \t]{0,20}filename(?!="")${VALUE}${OTHERS}[ \t]{0,20};?\r?$`, "i");
const PART_NAME = /;[ \t]{0,20}(filename|name)\*?[ \t]{0,20}=[ \t]{0,20}(?:"((?:[^"\\\r\n]|\\[^\n])*)"|([^;"\r\n]*))/gi;
const STREAMS = /^(?:(?:image|audio|video|font)\/|text\/event-stream|application\/(?:octet-stream|grpc|(?:x-)?ndjson|jsonl|(?:x-)?protobuf|zip|gzip|pdf|wasm|x-tar|vnd\.(?:apache|ms-|openxml)))/i;
const OTHER_CHARSET = /charset="?(?:utf-?7|ibm|cp(?:037|424|500|875|1026|1140)|x?-?ebcdic|iso-2022|hz-)/i;
const ACCOUNT = /(?:^|[&{, \t\n\r\f\v"])(?:user(?:_?name|_?id)?|e-?mail|login|account|phone|id|identifier)"?[ \t\n\r\f\v]{0,5}[=:][ \t\n\r\f\v]{0,5}"?([^"&,} \t\n\r\f\v]{1,100})/i;

const unescaped = (text) => (text.includes("\\") ? text.replace(/\\(?:u([0-9a-fA-F]{4})|([^]))/g, (_, code, c) => (code ? char(parseInt(code, 16)) : ESCAPED[c] ?? c)) : text);

/** The keys and strings of JSON, also when it is cut off, repeats a key or is not quite JSON. */
function* strings(text) {
  let key = "";
  for (const m of text.matchAll(STRING)) {
    const s = unescaped(m[1] ?? m[3] ?? "");
    if (m[2] || m[4]) {
      yield [KEY, s];
      if (key === "constructor" && s === "prototype") yield [KEY, "constructor.prototype"];
      key = s;
    } else {
      yield [key, s];
      key = "";
    }
  }
  if (text.includes("{{") || !JSON_REST.test(text.replace(STRING, " "))) yield ["", text];
}

const XML = /=[ \t\r\n]{0,5}(?:"([^"<]+)"|'([^'<]+)')|>([^<>]+)(?=<)|<!\[CDATA\[((?:[^\]]|\](?!\]>))+)/g;

/** The values of the attributes and the texts between the tags of XML, and the whole. */
function* xml(text) {
  yield [TEXT, text];
  for (const m of text.matchAll(XML)) yield ["", strip(m[1] ?? m[2] ?? m[3] ?? m[4])];
}

/** Names and values of a query string or form body, still encoded (normalize decodes them). */
function* pairs(text) {
  for (const part of text.split("&")) {
    const at = part.indexOf("="), name = at < 0 ? part : part.slice(0, at);
    let value = at < 0 ? "" : part.slice(at + 1);
    if (name) yield [KEY, name.replaceAll("+", " ")];
    if (!value) continue;
    value = value.replaceAll("+", " ");
    if (/^(?:%7b|%5b|[{[])/i.test(value)) yield* strings(value.replace(PERCENT, (_, a) => String.fromCharCode(parseInt(a, 16))));
    else yield [name, value];
  }
}

/** The Content-Disposition lines of a part. Servers read the names from there and nowhere else. */
const dispositions = (head) => head.split("\n").filter((line) => line.slice(0, 19).toLowerCase() === "content-disposition" && /^[ \t]*:/.test(line.slice(19)));

/** The names, file names and text fields of a multipart body. */
function* parts(text, contentType) {
  const m = BOUNDARY.exec(contentType), pieces = m ? `\n${text}`.split(`\n--${strip(m[1])}`) : [];
  if (pieces.length < 2) yield ["", text];
  for (const piece of pieces.slice(1)) {
    if (piece.startsWith("--")) continue;
    let at = piece.indexOf("\r\n\r\n"), gap = 4;
    if (at < 0) { at = piece.indexOf("\n\n"); gap = 2; }
    const head = at < 0 ? piece : piece.slice(0, at);
    let field = "";
    const given = dispositions(head);
    for (const p of head.matchAll(PART_NAME)) {
      const said = p[2] ?? strip(p[3]);
      if (p[1].toLowerCase() === "filename") yield [FILE, said]; else { field = said; yield [KEY, said]; }
    }
    const isFile = given.length > 0 && given.every((line) => UPLOAD.test(line)); // anything less clear may be a text field to the app
    if (at < 0) yield ["", piece];
    else if (!isFile) {
      const value = trimEnd(piece.slice(at + gap), "\r\n");
      if (value[0] === "{" || value[0] === "[") yield* strings(value);
      else if (value.startsWith("<?xml")) yield* xml(value);
      else yield [field, value];
    }
  }
}

/** [field name, text] for the text values of a request body. The content type is only a hint: the app may not read it. */
export function* bodyValues(body, contentType) {
  const kind = strip(before(contentType, ";")).toLowerCase(), read = body.subarray(0, MAX_BODY);
  const wide = read.subarray(0, 4).includes(0) || (read[0] === 0xff && read[1] === 0xfe) || (read[0] === 0xfe && read[1] === 0xff);
  const text = wide ? read.toString("latin1").replaceAll("\0", "") : single(read.toString("utf8"));
  const start = text.replace(/^[ \t\r\n\ufeff\xff\xfe]+/, "")[0];
  if (read[0] === 0xac && read[1] === 0xed && read[2] === 0 && read[3] === 5) yield [TEXT, '"aced0005"']; // a Java object, whatever the header calls it
  else if (kind.startsWith("multipart/")) yield* parts(text, contentType);
  else if (kind === "application/x-www-form-urlencoded") yield* pairs(text);
  else if (start && '{["'.includes(start)) yield* strings(text);
  else if (!kind || STREAMS.test(kind)) {
    const fetched = start === "<" ? FETCHES.exec(text) : null;
    if (FORM.test(text.trimStart())) yield* pairs(text);
    else if (fetched) yield [TEXT, fetched[0]]; // XML that loads something; the rest of a picture or a file is its own
    else if (text.startsWith("rO0AB")) yield [TEXT, text.slice(0, 200)];
  }
  else if (!text.slice(0, 2000).includes("\ufffd")) {
    if (start === "<" && kind.includes("xml")) yield* xml(text); else yield [TEXT, text];
    if (kind === "text/plain" && FORM.test(text.trimStart())) yield* pairs(text);
  }
}

const READERS = { gzip: [zlib.gunzipSync], "x-gzip": [zlib.gunzipSync], deflate: [zlib.inflateSync, zlib.inflateRawSync], br: [zlib.brotliDecompressSync] };

/** The first bytes of a compressed body, more than MAX_BODY when it is longer, or null when it cannot be read here. */
function inflated(body, encoding) {
  for (const read of READERS[strip(encoding).toLowerCase()] ?? []) {
    const flush = read === zlib.brotliDecompressSync ? zlib.constants.BROTLI_OPERATION_FLUSH : zlib.constants.Z_SYNC_FLUSH;
    // A small body can hold gigabytes, and there is no way to ask for the first part of them, so less of the body is read until it fits
    for (let low = 0, high = body.length, size = high, tries = 0; tries < 24; tries++) {
      try {
        const out = read(body.subarray(0, size), { finishFlush: flush, maxOutputLength: 16 * MAX_BODY });
        if (out.length > MAX_BODY || size === high) return out;
        low = size;
      } catch (e) {
        if (e.code !== "ERR_BUFFER_TOO_LARGE") break;
        high = size;
      }
      if (high - low < 2) return Buffer.alloc(MAX_BODY + 1);
      size = (low + high) >> 1;
    }
  }
  return null;
}

const LEAKS = RULES.leaks.map(([name, source]) => [name, pattern(source, "g")]);
const LEAK_HINT = /sk-|sk_live_|rk_live_|AKIA|ASIA|gh[pousr]_|github_pat_|xox[abprs]-|npm_|hf_|PRIVATE KEY|:\/\/[^ \t\n\r\f\v/"'<>]{1,60}:/;
const TEXT_TYPE = /text\/|json|javascript|xml/i;

/** [what, start, end] of every key in a piece of a response (a latin1 string, so offsets are bytes). */
export function leaks(text) {
  if (!LEAK_HINT.test(text)) return [];
  return LEAKS.flatMap(([name, rx]) => [...text.matchAll(rx)].map((m) => [name, m.index, m.index + m[0].length]));
}

// ---------------------------------------------------------------------------------------------------- addresses

/** The eight groups of an IPv6 address. */
function groups(address) {
  const [head, tail] = address.replace(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/, (_, a, b, c, d) => `${(a * 256 + +b).toString(16)}:${(c * 256 + +d).toString(16)}`).split("::");
  const left = head ? head.split(":") : [], right = tail ? tail.split(":") : [];
  return (tail === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill("0"), ...right]).map((g) => parseInt(g, 16));
}
const v4 = (high, low) => [high >> 8, high & 255, low >> 8, low & 255].join(".");

/** Is an address in one of these networks? IPv4 and IPv6 are kept apart, because to a BlockList 8.8.8.8 is also in ::/8. */
function networks(entries) {
  const lists = { ipv4: new net.BlockList(), ipv6: new net.BlockList() };
  for (const entry of entries) {
    const [a, bits] = entry.split("/"), family = net.isIPv6(a) ? "ipv6" : "ipv4";
    if (!net.isIP(a)) throw new TypeError(`not an address: ${entry}`);
    if (bits) lists[family].addSubnet(a, Number(bits), family); else lists[family].addAddress(a, family);
  }
  return (ip, family) => lists[family].check(ip, family);
}
const special = networks(RULES.special_networks);

const REFUSAL = { 403: "Forbidden\n", 404: "Not found\n", 413: "This request cannot be checked.\n", 429: "Too many attempts. Try again later.\n" };
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const under = (folders, path) => folders.some((f) => path === f || path.startsWith(`${f}/`));
const isSecret = (path) => SECRET_FILE.test(path);

/**
 * The decisions, without any web framework. A request is { method, path, query, headers, peer, body, cut }: header names in
 * lower case, path and query as sent, body a Buffer, cut when there is more of it. before() may refuse it; after() learns
 * from the app's answer.
 */
export class Guard {
  static BLOCK_SECONDS = 600; static WINDOW = 60; static MISSES = 20; static PRODUCT_MISSES = 3; static ATTACKS = 3; static EXCUSED = 60;
  static LOGINS = 10; static LOGIN_WINDOW = 300; static MAX_ADDRESSES = 20_000; static MAX_ACCOUNTS = 50_000;

  #names; #told = new Set();

  /** Options as in pah/webguard.py, where they are explained: mode, proxies, allow, text, addresses, onEvent, canary, checkBodies, leakMode, unjudged, clock (seconds). */
  constructor({ mode = "block", proxies = 0, allow = [], text = [], addresses = [], onEvent, canary = "", checkBodies = true, leakMode = "report", unjudged = "report", clock } = {}) {
    if (!["block", "observe"].includes(mode) || !["report", "mask", "off"].includes(leakMode) || !["report", "refuse"].includes(unjudged)) {
      throw new TypeError('mode is "block" or "observe"; leakMode is "report", "mask" or "off"; unjudged is "report" or "refuse"');
    }
    if (!Number.isInteger(proxies) || proxies < 0) throw new TypeError("proxies is the number of proxies of your own in front");
    const folders = (given) => [].concat(given).map((p) => p.toLowerCase().replace(/\/+$/, ""));
    Object.assign(this, { mode, proxies, allow: folders(allow), text: folders(text), canary, checkBodies, leakMode, unjudged });
    this.clock = clock ?? (() => performance.now() / 1000);
    this.onEvent = onEvent ?? ((event) => console.warn("pah.webguard", JSON.stringify(event)));
    this.trusted = networks([].concat(addresses));
    if (canary) { // the made-up file looks different for every secret, so nobody can recognise it
      const pick = createHash("sha256").update(`pah-names|${canary}`).digest();
      this.#names = [["APP_ENV", "NODE_ENV", "ENVIRONMENT", "STAGE"], ["API_TOKEN", "SERVICE_KEY", "INTERNAL_API_KEY", "ADMIN_TOKEN", "BACKEND_SECRET"],
        ["app", "svc", "api", "int", "key", "srv"], ["live", "prod", "main", "prd"], ["DEBUG=false", "LOG_LEVEL=info", "TZ=UTC", "PORT=8080"]].map((names, i) => names[pick[i] % names.length]);
    }
    this.seen = new Map();
    this.known = new Map();
    this.accounts = 0; // names of accounts remembered for all addresses together
  }

  /** [address, may it be blocked]. IPv6 clients are taken by their /64, which one customer usually holds. */
  address(req) {
    let raw = req.peer ?? "";
    const hops = "x-forwarded-for" in req.headers ? String(req.headers["x-forwarded-for"] ?? "").slice(-1024).split(",").map(strip).filter(Boolean) : [];
    if (this.proxies && hops.length >= this.proxies) raw = hops[hops.length - this.proxies];
    const known = this.#judged(raw);
    if (!known[1]) {
      if (raw && !known[0]) this.#once("setup", "address not understood");
      else if (!this.proxies && "x-forwarded-for" in req.headers) this.#once("setup", "behind a proxy, but proxies is 0: nobody can be blocked");
    } else if (hops.length && !this.proxies) {
      // Somebody's proxy with a public address (a CDN) that nobody told this guard about, or a visitor who writes the header.
      // Blocking the address alone would lock out everybody who comes through that proxy, for one request of one of them.
      this.#once("setup", "requests carry x-forwarded-for, but proxies is 0: if a CDN or a proxy of yours stands in front, set proxies");
      return [`${known[0]} for ${this.#judged(hops.at(-1))[0] || "nobody"}`, true];
    }
    return known;
  }

  #judged(raw) {
    let known = this.known.get(raw);
    if (!known) {
      if (this.known.size > Guard.MAX_ADDRESSES) this.known.clear();
      this.known.set(raw, (known = this.#judgeAddress(raw)));
    }
    return known;
  }

  #judgeAddress(raw) {
    let ip = strip(raw);
    if (ip[0] === "[") ip = before(ip.slice(1), "]");
    else if (ip.split(":").length === 2) ip = before(ip, ":");
    ip = before(ip, "%");
    const version = net.isIP(ip);
    if (!version) return ["", false];
    if (version === 6) {
      const g = groups(ip), zeros = (from, to) => g.slice(from, to).every((x) => !x);
      if ((zeros(0, 5) && g[5] === 0xffff) || (g[0] === 0x64 && g[1] === 0xff9b && zeros(2, 6))) ip = v4(g[6], g[7]);
      else if (g[0] === 0x2002) ip = v4(g[1], g[2]);
      else return [`${g.slice(0, 4).map((x) => x.toString(16)).join(":").replace(/(?:(?:^|:)0)+$/, "")}::/64`, !special(ip, "ipv6") && !this.trusted(ip, "ipv6")];
    }
    return [ip, !special(ip, "ipv4") && !this.trusted(ip, "ipv4")];
  }

  #state(address) {
    let state = this.seen.get(address);
    if (state) this.seen.delete(address);
    else state = { until: 0, misses: [], hits: [], excused: [0, 0, 0], logins: new Map() };
    this.seen.set(address, state);
    if (this.seen.size > Guard.MAX_ADDRESSES) this.#forget(this.#oldest(address));
    const now = (state.at = this.clock());
    for (let n = 0; n < 2; n++) { // the longest unseen stand first; two for each one that comes keeps the list as short as the traffic
      const [old, was] = this.seen.entries().next().value;
      if (old === address || was.until > now || now - was.at <= Guard.LOGIN_WINDOW) break;
      this.#forget(old);
    }
    return state;
  }

  #forget(address) {
    this.accounts -= this.seen.get(address)?.logins.size ?? 0;
    this.seen.delete(address);
  }

  /** The address to forget: the one not seen for longest, but rather one that is not blocked right now. */
  #oldest(added) {
    const now = this.clock();
    let first, n = 0;
    for (const [address, state] of this.seen) {
      first ??= address;
      if (n++ >= 50) break;
      if (state.until <= now && address !== added) return address;
    }
    return first;
  }

  blocked(address) { return (this.seen.get(address)?.until ?? 0) > this.clock(); }

  block(address, why, seconds = Guard.BLOCK_SECONDS) {
    this.#state(address).until = this.clock() + seconds;
    this.#event("blocked", why, address);
  }

  unblock(address) { this.#forget(address); }

  // ------------------------------------------------------------------------------------------------- judging

  #event(kind, rule, address, req) {
    const event = { event: kind, rule, address, mode: this.mode };
    if (req) Object.assign(event, { method: req.method, path: req.path.slice(0, 200) }); // the query may hold personal data
    try { this.onEvent(event); } catch (e) { console.error("pah.webguard: onEvent failed", e); }
  }

  #once(kind, rule, req) {
    const key = `${kind} ${rule} ${req ? this.#resolved(req)[0].slice(0, 200) : ""}`;
    if (this.#told.has(key) || this.#told.size >= 1000) return;
    this.#told.add(key);
    this.#event(kind, rule, "", req);
  }

  #resolved(req) { return (req.resolved ??= resolve(req.path || "/")); }

  /** Could a page or a message have made a browser send this (a picture, a link, a script), whoever is in front of it? */
  #byAPage({ headers }) { return "sec-fetch-site" in headers || Boolean(headers.referer || headers.origin); }

  /** [rules, field, value] of everything in the query and the body that is judged like text. */
  * #values(req) {
    if (req.query) for (const [name, value] of pairs(req.query)) yield [ATTACKS, name, value];
    if (!req.body?.length || !this.readsBody(req)) return;
    let { body } = req;
    const encoding = strip(req.headers["content-encoding"] ?? "").toLowerCase(), type = req.headers["content-type"] ?? "";
    if (encoding && encoding !== "identity") {
      body = inflated(body, encoding) ?? Buffer.alloc(0);
      req.unjudged ||= body.length > MAX_BODY ? "length" : body.length ? "" : "encoding";
    }
    if (OTHER_CHARSET.test(type)) req.unjudged = "encoding";
    for (const [name, value] of bodyValues(body, type)) yield [BODY_ATTACKS, name, value];
  }

  readsBody(req) { return this.checkBodies && !(this.text.length && under(this.text, this.#resolved(req)[0])); }

  /** The rule a request breaks by itself, whoever sent it. */
  judge(req) {
    lowered(req);
    const [path, climbs] = this.#resolved(req), raw = req.path || "/", { headers } = req;
    let found;
    if (isSecret(path) && !this.allow.includes(path)) return "secret-file";
    if (climbs) return "traversal";
    for (const name of RULES.path_headers) {
      if (!headers[name]) continue;
      const [other, out] = resolve(headers[name]);
      if (isSecret(other) && !this.allow.includes(other)) return "secret-file";
      if ((found = out ? "traversal" : attackIn(headers[name]))) return found;
      if (other !== path && !this.proxies) return "path-override"; // nobody in front of this server could have set it
    }
    if ((raw.includes("%") || raw.includes("..") || !PLAIN.test(raw.replaceAll("/", ""))) && (found = attackIn(raw, ATTACKS, NAMES))) return found;
    for (const name of RULES.upload_headers) if (headers[name] && (found = fileName(headers[name]))) return found;
    if (agent((headers["user-agent"] ?? "").slice(0, 300))[0]) return "scanner";
    const seen = new Map(), late = []; // value -> what its field made the guard overlook: 0 nothing, 1 names of classes and functions, 2 an attack
    for (const [rules, name, value] of this.#values(req)) {
      const quiet = name === TEXT || (name !== KEY && SECRET_FIELD.test(name));
      found = null;
      if (name === KEY && OPERATOR.test(value)) found = "nosql";
      else if (name === FILE && (found = fileName(value)));
      else if (plain(value) || (seen.has(value) && (quiet || seen.get(value) < (SEARCH_FIELD.test(name) ? 2 : 1)))) continue;
      else if (seen.size >= SUSPECTS && !seen.has(value)) { late.push(value); continue; } // a great many: the rest is judged together, so that no request takes long
      else {
        const left = quiet || SEARCH_FIELD.test(name) ? NAMES : [];
        let excused;
        [found, excused] = foundIn(value, rules, quiet, left);
        seen.set(value, excused ? 2 : left.length);
      }
      if (found) { req.fromBody = rules === BODY_ATTACKS; return found; }
    }
    if (late.length && (found = attackIn(late.join("\n"), BODY_ATTACKS, NAMES))) { req.fromBody = Boolean(req.body?.length); return found; }
    if (req.query && /<|%3c/i.test(req.query) && attackIn(req.query.replaceAll("+", " "), XSS)) return "xss";
    if (headers.cookie && (found = cookieAttack(headers.cookie))) return found;
    for (const name of RULES.address_headers) if (headers[name] && (found = attackIn(headers[name]))) return found;
    const joined = Object.values(headers).join("\n");
    if (HEADER_WORDS.some(([sign, words]) => joined.includes(sign) && words.some((word) => joined.includes(word)))) {
      for (const [name, value] of Object.entries(headers)) {
        if ((found = attackIn(value, HEADER_ATTACKS))) return found;
        if (value.toLowerCase().includes("<script") && ["referer", "user-agent", "x-forwarded-host"].includes(name)) return "xss";
      }
    }
    return null;
  }

  /** { status, rule, address, decoy } to refuse the request, or null. In observe mode it reports and returns null. */
  before(req) {
    lowered(req);
    if (req.cut) req.unjudged = "length";
    const [path, climbs] = this.#resolved(req);
    if (this.allow.length && under(this.allow, path) && !climbs && (this.allow.includes(path) || !isSecret(path))) return null;
    const [address, blockable] = this.address(req);
    let decision = null, used, rule, keys;
    if (address && this.mode === "block" && this.blocked(address)) decision = { status: 403, rule: "address", address };
    else if (this.canary && (used = this.#replayed(req))) {
      decision = { status: 403, rule: "canary", address };
      if (blockable && used[1]) this.block(address, `used the made-up key given to ${used[0]}`);
      else this.#event("refused", "canary", address, req);
    } else if ((rule = this.judge(req))) {
      decision = { status: rule === "secret-file" ? 404 : 403, rule, address };
      this.#event("refused", rule, address, req);
      if (blockable && this.#enough(address, req, rule)) this.block(address, rule);
      if (rule === "secret-file" && this.canary) Object.assign(decision, { status: 200, decoy: this.#decoy(address) });
    } else if (req.unjudged && this.unjudged === "refuse") {
      decision = { status: 413, rule: "unjudged", address };
      this.#event("refused", "unjudged", address, req);
    } else if (blockable && req.method === "POST" && LOGIN.test(path) && this.#guessing(address, req)) decision = { status: 429, rule: "login", address };
    else if (blockable && (keys = this.#basic(req)) && !this.#reserve(address, keys, null, Guard.LOGINS)) {
      decision = { status: 429, rule: "login", address };
      this.#event("refused", "login", address, req);
    } else if (req.unjudged) this.#once("unjudged", req.unjudged, req);
    return this.mode === "block" ? decision : null;
  }

  /** Has this address been refused often enough to block it? One request that a page may have made is not enough. */
  #enough(address, req, rule) {
    const now = this.clock(), state = this.#state(address);
    if (this.#byAPage(req) || agent((req.headers["user-agent"] ?? "").slice(0, 300))[1]) return this.#excused(state, now, 1) > Guard.EXCUSED;
    state.hits.push([now, req.fromBody ? 1 : 3]);
    if (state.hits.length > 3 * Guard.ATTACKS) state.hits.shift();
    return rule === "secret-file" || rule === "scanner" || state.hits.reduce((sum, [at, w]) => (now - at <= Guard.WINDOW ? sum + w : sum), 0) >= 3 * Guard.ATTACKS;
  }

  #excused(state, now, kind) {
    if (now - state.excused[0] > Guard.WINDOW) state.excused = [now, 0, 0];
    return ++state.excused[kind];
  }

  /** Learn from the app's answer: its status, and its headers with names in lower case. */
  after(req, status, headers = {}) {
    if (req.slot) this.#loginAnswered(req, status, headers);
    const [address, blockable] = this.address(req);
    if (!blockable) return;
    const now = this.clock();
    let [path] = this.#resolved(req);
    if (status === 404) {
      const site = req.headers["sec-fetch-site"] ?? "none", madeFor = req.headers["sec-fetch-dest"] ?? "document";
      const product = site === "none" && PRODUCT_PAGE.test(path), state = this.#state(address);
      let scan;
      if (path.length > 60) path = sha256(path).slice(0, 16);
      if ((madeFor !== "document" && site !== "none") || site === "cross-site" || agent((req.headers["user-agent"] ?? "").slice(0, 300))[1]) scan = this.#excused(state, now, 2) > 10 * Guard.EXCUSED;
      else {
        const { misses } = state;
        if (!misses.some((m) => m.path === path)) misses.push({ at: now, path, product });
        if (misses.length > Guard.MISSES) misses.shift();
        const recent = misses.filter((m) => now - m.at <= Guard.WINDOW);
        scan = recent.length >= Guard.MISSES || recent.filter((m) => m.product).length >= Guard.PRODUCT_MISSES;
      }
      if (scan) this.block(address, "scan");
    } else if (status === 401) {
      const keys = this.#basic(req);
      if (keys) this.#reserve(address, keys, now, Guard.LOGINS);
    }
  }

  // ------------------------------------------------------------------------------------------------- logins

  /** Take one of the tries for each key; false when one has none left. Without a time, only look. */
  #reserve(address, keys, now, limit) {
    if (now === null) {
      const known = this.seen.get(address)?.logins;
      return !known || !keys.some((key) => known.get(key)?.at.length === known.get(key)?.most && known.has(key) && this.clock() - known.get(key).at[0] <= Guard.LOGIN_WINDOW);
    }
    const { logins } = this.#state(address), tries = [];
    for (const [n, key] of keys.entries()) {
      if (!logins.has(key)) {
        logins.set(key, { at: [], most: limit * (n ? 5 : 1) });
        this.accounts++;
        if (logins.size > 200) { logins.delete(logins.keys().next().value); this.accounts--; }
      }
      tries.push(logins.get(key) ?? { at: [], most: limit });
    }
    if (tries.some((t) => t.at.length === t.most && now - t.at[0] <= Guard.LOGIN_WINDOW)) return false;
    for (const t of tries) { t.at.push(now); if (t.at.length > t.most) t.at.shift(); }
    if (this.accounts > Guard.MAX_ACCOUNTS) {
      for (const state of this.seen.values()) { // from the address not seen for longest
        if (state.logins !== logins) { this.accounts -= state.logins.size; state.logins.clear(); }
        if (this.accounts <= 0.9 * Guard.MAX_ACCOUNTS) break;
      }
    }
    return true;
  }

  /** The account a request logs in to with HTTP Basic, whatever page it asks for. */
  #basic(req) {
    const m = /^basic +(.*)$/i.exec((req.headers.authorization ?? "").slice(0, 500));
    if (!m) return null;
    const said = Buffer.from(m[1], "base64"), at = said.indexOf(":");
    return [`basic ${sha256(at < 0 ? said : said.subarray(0, at)).slice(0, 16)}`, "basic all"];
  }

  /** A login is counted when it comes in, so that many sent at once do not slip through, and given back when it works. */
  #guessing(address, req) {
    const m = ACCOUNT.exec((req.body ?? Buffer.alloc(0)).subarray(0, 4096).toString("latin1")), now = this.clock();
    // what another site makes a browser send has tries of its own, so it cannot use up the visitor's
    const cross = req.headers["sec-fetch-site"] === "cross-site" ? "cross " : "";
    const keys = [cross + (m ? sha256(m[1].toLowerCase()).slice(0, 16) : ""), `${cross}all`];
    if (this.#reserve(address, keys, now, Guard.LOGINS)) {
      req.slot = [address, keys, now];
      return false;
    }
    this.#event("refused", "login", address, req);
    return true;
  }

  #loginAnswered(req, status, headers) {
    const to = status >= 300 && status < 400 ? headers.location ?? "" : "";
    const failed = [400, 401, 403, 409, 422, 423, 429].includes(status) || (status === 200 && /html/i.test(headers["content-type"] ?? "") && !("set-cookie" in headers))
      || (to && resolve(before(to, "?"))[0] === this.#resolved(req)[0]);
    if (!failed) {
      const [address, keys, at] = req.slot, { logins } = this.#state(address);
      for (const key of keys) {
        const tries = logins.get(key)?.at ?? [], n = tries.indexOf(at);
        if (n >= 0) tries.splice(n, 1);
      }
    }
    req.slot = null;
  }

  // ------------------------------------------------------------------------------------------------- made-up keys

  #mark(nonce) { return nonce + createHmac("sha256", this.canary).update(`pah-canary|${nonce}`).digest("hex").slice(0, 24); }

  #decoy(address) {
    const [env, name, one, two, line] = this.#names;
    return `${env}=production\n${line}\n${name}=${one}_${two}_${this.#mark(sha256(address).slice(0, 8))}\n`;
  }

  /** [who was given the made-up key in this request, does it stand where no page can make a browser put it?] */
  #replayed(req) {
    const prefix = `${this.#names[2]}_${this.#names[3]}_`;
    const sent = [...Object.entries(req.headers).map(([k, v]) => [v, k === "authorization" || k === "x-api-key"]), [req.path, false], [req.query ?? "", false], [req.body?.length ? req.body.toString("latin1") : "", false]];
    const basic = /^basic +(.*)$/i.exec((req.headers.authorization ?? "").slice(0, 500));
    if (basic) sent.push([Buffer.from(basic[1], "base64").toString("latin1"), true]);
    for (let [value, sure] of sent) {
      if (value.includes("%")) value = value.replace(PERCENT, (_, a) => String.fromCharCode(parseInt(a, 16)));
      if (!value.includes(prefix)) continue;
      for (const [all, nonce] of value.matchAll(new RegExp(`${prefix}([0-9a-f]{8})[0-9a-f]{24}`, "g"))) {
        if (timingSafeEqual(Buffer.from(this.#mark(nonce)), Buffer.from(all.slice(prefix.length)))) return [nonce, sure];
      }
    }
    return null;
  }

  // ------------------------------------------------------------------------------------------------- responses

  checksResponse(headers) {
    const kind = headers["content-type"] ?? "";
    return this.leakMode !== "off" && !headers["content-encoding"] && (!kind || TEXT_TYPE.test(kind)) && !(headers["content-disposition"] ?? "").startsWith("attachment");
  }

  /** Report keys in a whole response body (a Buffer), and hide them when leakMode is "mask". */
  response(req, body) { return new Answer(this, req, {}).feed(body, true); }

  leaked(name, req) { this.#event("leak", name, "", req); }
}

const NOTHING = Buffer.alloc(0);

/** The body of one response, piece by piece. Keys are hidden at the same length, so Content-Length stays right. */
class Answer {
  #held = NOTHING; #told = new Set();

  constructor(guard, req, headers) {
    this.guard = guard;
    this.req = req;
    this.checks = guard.checksResponse(headers);
    this.masks = this.checks && guard.leakMode === "mask" && guard.mode === "block";
    this.waits = !(headers["content-type"] ?? "").includes("event-stream");
  }

  feed(piece, last = false) {
    if (!this.checks) return piece;
    const body = this.#held.length ? Buffer.concat([this.#held, piece]) : piece, text = body.toString("latin1"), found = leaks(text);
    for (const name of [...new Set(found.map((f) => f[0]))].sort()) {
      if (this.#told.has(name)) continue;
      this.#told.add(name);
      this.guard.leaked(name, this.req);
    }
    if (!this.masks) {
      this.#held = last ? NOTHING : Buffer.from(body.subarray(-300));
      return piece;
    }
    const keep = last || !this.waits ? 0 : unfinished(text), out = found.length ? Buffer.from(body) : body;
    for (const [, start, end] of found) out.fill("*", start + 4, end);
    this.#held = keep ? Buffer.from(body.subarray(-keep)) : NOTHING;
    return keep ? out.subarray(0, out.length - keep) : out;
  }
}

/** How many bytes at the end may be the beginning of a key that goes on in the next piece. */
function unfinished(text) {
  const at = text.slice(-8200).lastIndexOf("-----BEGIN");
  if (at >= 0 && !text.slice(-8200).includes("-----END", at)) return Math.min(text.length, 8200) - at;
  let keep = 0;
  while (keep < 300 && keep < text.length && !" \n\t\"'<>,{}".includes(text[text.length - 1 - keep])) keep++;
  return keep;
}

// --------------------------------------------------------------------------------------------------- middleware

const failed = (what, e) => console.error(`pah.webguard: ${what}`, e); // never take the app down with the guard

/** Headers as the guard takes them: names in lower case, repeated ones joined. Node.js also takes a list of names and values. */
/** Header names as the rules know them, for whoever calls the guard without one of the adapters. */
function lowered(req) {
  req.headers ??= {};
  for (const name in req.headers) {
    if (name === name.toLowerCase()) continue;
    req.headers = Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k.toLowerCase(), v]));
    return;
  }
}

function flat(headers) {
  const out = {}, entries = Array.isArray(headers) ? (Array.isArray(headers[0]) ? headers : headers.flatMap((k, i) => (i % 2 ? [] : [[k, headers[i + 1]]]))) : Object.entries(headers ?? {});
  for (const [k, v] of entries) {
    const name = String(k).toLowerCase(), value = Array.isArray(v) ? v.join(", ") : String(v ?? "");
    out[name] = name in out ? `${out[name]}, ${value}` : value;
  }
  return out;
}

/** Whether a body that calls itself a picture or a stream begins like something an app would read as data. Give it each piece as it comes:
 * true, false, or null while there is too little to tell, since the first piece can be a single blank or half a name. */
function texty() {
  let start = "";
  return (piece) => {
    let from = 0;
    if (!start) while (from < piece.length && (piece[from] === 32 || (piece[from] >= 9 && piece[from] <= 13))) from++;
    start += Buffer.from(piece.buffer, piece.byteOffset + from, Math.min(200, piece.length - from)).toString("latin1");
    return start[0] === "{" || start[0] === "[" || FORM.test(start) ? true : HALF_A_NAME.test(start) ? null : false;
  };
}

/** [up to MAX_BODY bytes of a node request, is there more?], put back so that the app can read the whole body. */
async function peek(req) {
  const length = Number(req.headers["content-length"] ?? NaN);
  if (length === 0 || (Number.isNaN(length) && !req.headers["transfer-encoding"] && req.httpVersionMajor < 2)) return [NOTHING, false];
  if (req.body !== undefined && (req.readableEnded || req.complete)) { // a body parser ran first
    const body = Buffer.isBuffer(req.body) ? req.body : Buffer.from(typeof req.body === "string" ? req.body : JSON.stringify(req.body) ?? "");
    return [body.subarray(0, MAX_BODY), body.length > MAX_BODY];
  }
  const parts = [], begins = texty();
  let judged = STREAMS.test(req.headers["content-type"] ?? "") ? null : true;
  // Reading on when all has come would end the request, and then nothing can be put back
  const arrived = () => req.complete || Boolean(req.httpVersionMajor > 1 && req.stream?.readableEnded);
  let size = 0;
  while (size < MAX_BODY) {
    const chunk = req.read();
    if (chunk) {
      parts.push(chunk);
      size += chunk.length;
      if (judged === null) judged = begins(chunk); // once known, not looked at again: a body can come in thousands of pieces
      if (size >= length || judged === false) break; // not something that is judged, and the app may answer before it ends
    } else if (req.readableEnded || req.destroyed || arrived()) break;
    else {
      await new Promise((resolve) => {
        const done = () => { for (const name of ["readable", "end", "close", "error"]) req.off(name, done); resolve(); };
        for (const name of ["readable", "end", "close", "error"]) req.on(name, done);
      });
      if (arrived() && !req.readableLength) break;
    }
  }
  const body = Buffer.concat(parts);
  if (body.length && !req.readableEnded) req.unshift(body);
  return [body, body.length > MAX_BODY || (body.length === MAX_BODY && body.length !== length)];
}

/** What the guard needs to know about a node request. */
function asks(req, url, headers) {
  const at = url.indexOf("?");
  return { method: req.method, path: at < 0 ? url : url.slice(0, at), query: at < 0 ? "" : url.slice(at + 1), headers, peer: req.socket?.remoteAddress ?? "", body: NOTHING, cut: false };
}

/** Watch the answer: its status, and the keys in its text. */
function watch(guard, asked, res) {
  let answer = null;
  const { writeHead, write, end } = res;
  const began = (more) => {
    if (answer) return;
    answer = { checks: false };
    try {
      const headers = { ...flat(res.getHeaders()), ...(more && typeof more === "object" ? flat(more) : {}) };
      answer = new Answer(guard, asked, headers);
      guard.after(asked, res.statusCode, headers);
    } catch (e) { failed("answer not checked", e); }
  };
  const cleaned = (chunk, encoding, last) => {
    if (!answer.checks || (chunk !== undefined && chunk !== null && typeof chunk !== "string" && !ArrayBuffer.isView(chunk))) return chunk;
    try {
      const bytes = !chunk ? NOTHING : typeof chunk === "string" ? Buffer.from(chunk, typeof encoding === "string" ? encoding : "utf8") : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      const out = answer.feed(bytes, last);
      return out === bytes ? chunk : out;
    } catch (e) { failed("answer not checked", e); return chunk; }
  };
  res.writeHead = function (status, ...rest) {
    if (Number.isInteger(status)) res.statusCode = status;
    began(rest.at(-1));
    return writeHead.call(this, status, ...rest);
  };
  res.write = function (chunk, ...rest) { began(); return write.call(this, cleaned(chunk, rest[0], false), ...rest); };
  res.end = function (...given) {
    began();
    const chunk = typeof given[0] === "function" ? undefined : given.shift(), out = cleaned(chunk, given[0], true);
    return out === undefined || out === null ? end.call(this, ...given.filter((x) => typeof x === "function")) : end.call(this, out, ...given);
  };
}

/** The guard as middleware. The options are those of Guard; pass { guard } to share one Guard. */
export function webguard(options = {}) {
  const guard = options.guard ?? new Guard(options);

  async function middleware(req, res, next) {
    let decision = null;
    try {
      const headers = flat(req.headers), asked = asks(req, req.originalUrl ?? req.url, headers);
      if (guard.readsBody(asked)) [asked.body, asked.cut] = await peek(req);
      if (req.body !== undefined && typeof req.body === "object" && !Buffer.isBuffer(req.body)) { headers["content-type"] = "application/json"; delete headers["content-encoding"]; }
      decision = guard.before(asked);
      if (!decision) {
        if (guard.leakMode === "mask") delete req.headers["accept-encoding"]; // a key cannot be hidden in a compressed answer
        watch(guard, asked, res);
      }
    } catch (e) { failed("request not checked", e); }
    if (!decision) return next();
    const body = decision.decoy ?? REFUSAL[decision.status];
    res.writeHead(decision.status, {
      "Content-Type": "text/plain; charset=utf-8", "Content-Length": Buffer.byteLength(body), "Cache-Control": "no-store", ...(req.complete || req.httpVersionMajor > 1 ? {} : { Connection: "close" }),
    });
    res.end(req.method === "HEAD" ? undefined : body);
  }

  middleware.guard = guard;
  middleware.node = (handler) => (req, res) => middleware(req, res, () => handler(req, res));

  /** Wrap a (Request, ...rest) => Response handler. address(request, ...rest) gives the client's address where the platform knows it. */
  middleware.fetch = (handler, { address = () => "" } = {}) => async (request, ...rest) => {
    let decision = null, asked;
    try {
      const url = new URL(request.url), headers = Object.fromEntries(request.headers), parts = [];
      let size = 0, cut = false;
      asked = { method: request.method, path: url.pathname, query: url.search.slice(1), headers, peer: address(request, ...rest) ?? "" };
      if (request.body && headers["content-length"] !== "0" && guard.readsBody(asked)) {
        const reader = request.clone().body.getReader(), begins = texty();
        let judged = STREAMS.test(headers["content-type"] ?? "") ? null : true;
        for (cut = true; size < MAX_BODY;) {
          const { done, value } = await reader.read();
          if (done) { cut = false; break; }
          parts.push(value);
          size += value.length;
          if (judged === null) judged = begins(value);
          if (judged === false) { cut = false; break; }
        }
        reader.cancel().catch(() => {});
      }
      Object.assign(asked, { body: Buffer.concat(parts), cut: cut || size > MAX_BODY });
      decision = guard.before(asked);
      if (!decision && guard.leakMode === "mask" && headers["accept-encoding"]) {
        const { "accept-encoding": _, ...kept } = headers;
        request = new Request(request, { headers: kept });
      }
    } catch (e) { failed("request not checked", e); }
    if (decision) return new Response(request.method === "HEAD" ? null : decision.decoy ?? REFUSAL[decision.status], { status: decision.status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });
    const response = await handler(request, ...rest);
    try {
      if (!asked || !response) return response;
      const headers = Object.fromEntries(response.headers), answer = new Answer(guard, asked, headers);
      guard.after(asked, response.status, headers);
      if (!response.body || !answer.checks) return response;
      const checked = new TransformStream({
        transform(chunk, out) { out.enqueue(typeof chunk === "string" ? chunk : answer.feed(Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength))); },
        flush(out) { const rest = answer.masks ? answer.feed(NOTHING, true) : NOTHING; if (rest.length) out.enqueue(rest); },
      });
      return new Response(response.body.pipeThrough(checked), response);
    } catch (e) { failed("answer not checked", e); return response; }
  };
  return middleware;
}

export default webguard;

// ------------------------------------------------------------------------------------ in front of another program

// What concerns one connection only, and what a visitor may not say about their own address
const ONE_HOP = new Set(["connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "expect", "http2-settings"]);
const ABOUT_VISITOR = new Set(["x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-server", "x-forwarded-ssl", "forwarded", "x-real-ip", ...RULES.address_headers]);

/** The headers of a message as sent, without those of one connection. */
function passed(raw, drop = () => false) {
  const headers = [];
  for (let i = 0; i < raw.length; i += 2) if (!ONE_HOP.has(raw[i].toLowerCase()) && !drop(raw[i].toLowerCase())) headers.push(raw[i], raw[i + 1]);
  return headers;
}

const isWebSocket = (req) => req.method === "GET" && /(?:^|[ ,])websocket(?:[ ,]|$)/i.test(req.headers.upgrade ?? "") && !Number(req.headers["content-length"] ?? 0) && !req.headers["transfer-encoding"];

const REPEATABLE = new Set(["GET", "HEAD", "OPTIONS"]);

/** A server that passes what the guard lets through to an app on this machine, WebSockets included.
 *  requestTimeout: how many milliseconds a visitor may take to send a request (0: as long as they like). */
export function proxy(target, { requestTimeout = 300_000, ...options } = {}) {
  const { protocol, hostname, port } = new URL(/^\d+$/.test(target) ? `http://127.0.0.1:${target}` : target);
  if (protocol !== "http:") throw new TypeError("the app must be reachable over http://");
  const guarded = webguard(options), { guard } = guarded, to = { host: hostname.replace(/^\[|\]$/g, ""), port: port || 80, setHost: false, maxHeaderSize: 1 << 20 };
  const agentFor = new http.Agent({ keepAlive: true });

  const headersFor = (req) => {
    const headers = passed(req.rawHeaders, (name) => name === "x-forwarded-for" || (!guard.proxies && ABOUT_VISITOR.has(name)) || (name.includes("_") && ABOUT_VISITOR.has(name.replaceAll("_", "-")))
      || (guard.leakMode === "mask" && name === "accept-encoding"));
    const earlier = guard.proxies && req.headers["x-forwarded-for"] ? `${req.headers["x-forwarded-for"]}, ` : "";
    if (!req.headers.host) headers.push("Host", `${hostname}:${to.port}`);
    return [...headers, "X-Forwarded-For", earlier + (req.socket.remoteAddress ?? "").replace(/^::ffff:(?=\d+\.)/i, "")];
  };

  const answerBadly = (res, status, text) => {
    if (res.headersSent) return res.destroy();
    for (const name of res.getHeaderNames()) res.removeHeader(name);
    res.writeHead(status, http.STATUS_CODES[status], { "Content-Type": "text/plain; charset=utf-8", "Content-Length": Buffer.byteLength(text), "Cache-Control": "no-store", Connection: "close" });
    res.end(text);
  };

  /** Hand the app's answer to the visitor. */
  const relay = (answer, res) => {
    try {
      res.writeHead(answer.statusCode, answer.statusMessage, passed(answer.rawHeaders));
    } catch (e) {
      failed("the app's answer cannot be passed on", e);
      answer.destroy();
      return answerBadly(res, 502, "The app gave an answer that cannot be passed on.\n");
    }
    answer.on("error", () => res.destroy());
    answer.on("end", () => {
      try { if (answer.rawTrailers.length && res.chunkedEncoding) res.addTrailers(pairsOf(answer.rawTrailers)); } catch (e) { failed("trailers", e); }
      res.end();
    });
    answer.pipe(res, { end: false });
  };
  const pairsOf = (raw) => raw.flatMap((k, i) => (i % 2 ? [] : [[k, raw[i + 1]]]));

  const forward = (req, res, again = false) => {
    const chunked = Boolean(req.headers["transfer-encoding"]), length = req.headers["content-length"], hasBody = chunked || Number(length ?? 0) > 0;
    // A connection that is kept can be closed by the app at any moment. Only what changes nothing goes over one, and is sent again then.
    const repeatable = !hasBody && REPEATABLE.has(req.method);
    let up, answered = false;
    try {
      const headers = headersFor(req);
      if (chunked) headers.push("Transfer-Encoding", "chunked");
      else if (length === undefined && ["POST", "PUT", "PATCH"].includes(req.method)) headers.push("Content-Length", "0");
      up = http.request({ ...to, method: req.method, path: req.url, headers, agent: repeatable ? agentFor : false });
    } catch (e) {
      failed("a request cannot be passed on", e);
      return answerBadly(res, 400, "Bad request\n");
    }
    up.on("error", (e) => {
      if (hasBody) { req.unpipe(up); req.resume(); }
      if (answered) return; // it answered without reading the whole body, such as "too large": relay hands that on
      answered = true;
      if (repeatable && up.reusedSocket && !again && !res.headersSent && !res.destroyed && e.code === "ECONNRESET") forward(req, res, true);
      else answerBadly(res, 502, hasBody && /^(?:ECONNRESET|EPIPE)$/.test(e.code) ? "The app closed the connection before it had read the whole request.\n" : "The app does not answer.\n");
    });
    up.on("information", ({ statusCode, headers }) => {
      try { if (statusCode === 103 && res.writeEarlyHints && headers.link) res.writeEarlyHints(headers); else if (statusCode === 102) res.writeProcessing(); } catch (e) { failed("an early answer", e); }
    });
    up.on("response", (answer) => { answered = true; relay(answer, res); });
    up.on("close", () => { if (!answered) answerBadly(res, 502, "The app does not answer.\n"); }); // such as a 101 that nobody asked for
    res.on("close", () => { if (!res.writableFinished) up.destroy(); });
    if (!hasBody) return up.end();
    req.on("error", () => up.destroy());
    req.on("end", () => {
      try { if (chunked && req.rawTrailers.length) up.addTrailers(pairsOf(req.rawTrailers)); } catch (e) { failed("trailers", e); }
      up.end();
    });
    req.pipe(up, { end: false });
  };

  const serve = guarded.node((req, res) => forward(req, res));
  const waiting = new WeakMap(); // connection -> answers it still owes
  const handle = (req, res) => {
    const { socket } = req;
    waiting.set(socket, (waiting.get(socket) ?? 0) + 1);
    res.on("close", () => waiting.set(socket, waiting.get(socket) - 1));
    res.on("error", () => {});
    serve(req, res).catch((e) => { failed("request", e); answerBadly(res, 500, "Something went wrong.\n"); });
  };
  const server = http.createServer({ shouldUpgradeCallback: isWebSocket, requestTimeout }, handle); // Node.js before 24.9 does not know the first option, so see below

  server.on("upgrade", (req, socket, head) => {
    socket.on("error", () => {});
    if (waiting.get(socket)) { // asked for while an earlier answer is on its way, which no browser does: that answer is the last one
      const last = setInterval(() => { if (!waiting.get(socket) || socket.destroyed) { clearInterval(last); socket.end(); } }, 20);
      return;
    }
    try { upgrade(req, socket, head); } catch (e) { failed("an upgrade", e); socket.destroy(); }
  });
  const upgrade = (req, socket, head) => {
    socket.setTimeout(0);
    const res = new http.ServerResponse(req);
    res.assignSocket(socket);
    res.shouldKeepAlive = false;
    res.on("finish", () => { res.detachSocket(socket); socket.end(); });
    if (!isWebSocket(req)) { // such as an offer to go on in HTTP/2, which is answered like any request
      if (req.headers["transfer-encoding"] || Number(req.headers["content-length"] ?? 0)) return answerBadly(res, 400, "Bad request\n");
      return handle(req, res);
    }
    try {
      const asked = asks(req, req.url, flat(req.headers)), decision = guard.before(asked);
      if (decision) return answerBadly(res, decision.status, decision.decoy ?? REFUSAL[decision.status]);
      const up = http.request({ ...to, method: "GET", path: req.url, headers: [...headersFor(req), "Connection", "Upgrade", "Upgrade", "websocket"], agent: false });
      up.on("error", () => answerBadly(res, 502, "The app does not answer.\n"));
      up.on("response", (answer) => { guard.after(asked, answer.statusCode, flat(answer.rawHeaders)); relay(answer, res); });
      up.on("upgrade", (answer, app, first) => {
        app.on("error", () => socket.destroy());
        app.on("close", () => socket.destroy());
        app.setTimeout(0);
        if (socket.destroyed || res.headersSent) return app.destroy();
        res.detachSocket(socket);
        let text = `HTTP/1.1 101 ${answer.statusMessage}\r\n`;
        for (const [name, value] of [...pairsOf(passed(answer.rawHeaders)), ["Connection", "Upgrade"], ["Upgrade", "websocket"]]) text += `${name}: ${value}\r\n`;
        socket.write(Buffer.from(`${text}\r\n`, "latin1"));
        if (first.length) socket.write(first);
        if (head.length) app.write(head);
        socket.pipe(app).pipe(socket);
      });
      socket.on("close", () => up.destroy());
      up.end();
    } catch (e) {
      failed("a WebSocket cannot be passed on", e);
      answerBadly(res, 400, "Bad request\n");
    }
  };
  server.on("close", () => agentFor.destroy());
  return server;
}

function main(argv) {
  const usage = "usage: node pah-webguard.mjs --listen [HOST:]PORT --to PORT|URL [--observe] [--proxies N] [--mask-leaks] [--refuse-unjudged] [--request-timeout SECONDS] [--allow PATH]... [--text PATH]... [--address NETWORK]...";
  const options = { allow: [], text: [], addresses: [] }, stop = () => { console.error(usage); process.exit(2); };
  let listen, to;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--listen") listen = argv[++i];
    else if (argv[i] === "--to") to = argv[++i];
    else if (argv[i] === "--proxies") options.proxies = Number(argv[++i]);
    else if (argv[i] === "--allow") options.allow.push(argv[++i] ?? stop());
    else if (argv[i] === "--text") options.text.push(argv[++i] ?? stop());
    else if (argv[i] === "--address") options.addresses.push(argv[++i] ?? stop());
    else if (argv[i] === "--request-timeout") { options.requestTimeout = Number(argv[++i]) * 1000; if (!(options.requestTimeout >= 0)) stop(); }
    else if (argv[i] === "--observe") options.mode = "observe";
    else if (argv[i] === "--mask-leaks") options.leakMode = "mask";
    else if (argv[i] === "--refuse-unjudged") options.unjudged = "refuse";
    else stop();
  }
  if (!listen || !to) stop();
  const at = listen.lastIndexOf(":"), host = at < 0 ? "127.0.0.1" : listen.slice(0, at).replace(/^\[|\]$/g, ""), port = Number(listen.slice(at + 1));
  proxy(to, { ...options, canary: process.env.PAH_WEBGUARD_CANARY ?? "" }).listen(port, host, () => console.log(`pah webguard: http://${host}:${port} -> ${to}${options.mode === "observe" ? " (observing only)" : ""}`));
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2));
