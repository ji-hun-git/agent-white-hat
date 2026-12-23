"""Documents and shortcuts that start a program, or fetch one, when somebody opens them: macros in Office files, templates and objects
loaded from an address, DDE fields and formulas, PDF launch actions, Windows shortcuts, desktop entries, and the small Windows files that
send your password hash to a server when a folder is merely looked at.

An agent that is asked to summarise a document opens the same files. Everything here is read as data; nothing is rendered or evaluated.
"""
from __future__ import annotations

import io
import posixpath
import re
import struct
import zipfile
import zlib
from html import unescape
from urllib.parse import unquote

from .hosts import classify_host, host_of
from .lazyre import lazy
from .model import rank, rule

R_DOCUMENT = rule(
    "PAH-F007", "Document or shortcut that starts something when it is opened",
    "Macros that run on opening, a template or object loaded from an address (Follina, CVE-2022-30190), a DDE formula, a PDF launch action "
    "or a shortcut whose target is a shell: opening the file is enough. Files such as .library-ms and .scf give your Windows password hash "
    "to a server when the folder is shown (CVE-2025-24071).",
    "Do not open it. Ask for a plain copy, or open it in a viewer that runs nothing.",
    attack=("T1204.002", "T1221", "T1559.002", "T1187"), owasp=(),
    refs=("https://attack.mitre.org/techniques/T1221/", "https://nvd.nist.gov/vuln/detail/CVE-2022-30190", "https://nvd.nist.gov/vuln/detail/CVE-2025-24071"))

OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
LIMIT = 40 * 1024 * 1024
_OFFICE = (".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xlsb", ".xltx", ".xltm", ".xlam", ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm", ".ppam", ".vsdx", ".vsdm")
_OPEN_DOCUMENT = (".odt", ".ods", ".odp", ".odg", ".fodt", ".fods", ".fodp")

_ON_OPEN = lazy(r"\b(?:Auto_?(?:Open|Exec|Close|New|Activate)|Document_?(?:Open|Close|New|Change|BeforeClose)|Workbook_?(?:Open|Activate|BeforeClose|Deactivate)|Worksheet_(?:Calculate|Activate)|\w+_(?:Layout|Painted|MouseMove))\b", re.I)
_STARTS = lazy(r"\bShell\s*\(|\bShell\s+[\"\w]|WScript\.Shell|Shell\.Application|URLDownloadToFile|WinHttp|MSXML2|XMLHTTP|ADODB\.Stream|\bpowershell|\bmshta|\brundll32|\bregsvr32|\bcertutil|\bbitsadmin|cmd(?:\.exe)?[\"']?\s*(?:(?:&\s*[\"'])\s*)?/[ck]\b"
               r"|winmgmts:|Win32_Process|\bMacScript\b|AppleScriptTask|ExecuteExcel4Macro|\bCreateThread\b|VirtualAlloc|RtlMoveMemory", re.I)
_PROGRAMS = lazy(r"(?:^|[\\/\s\"'(])(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|msbuild|installutil|curl|wget|ssh|conhost|forfiles|explorer|sh|bash|zsh|python[\d.]*|node|osascript|perl|wsl|scriptrunner|pcalua|hh|cmstp|odbcconf)(?:\.exe)?(?=$|[\s\"'),/])", re.I)
_RUNNABLE = lazy(r"\.(?:exe|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|lnk|jar|cpl|dll|app|command|sh|py|pif|application|appref-ms|xll)(?=$|[\s\"')?#])", re.I)
_LOADED_FROM = ("attachedtemplate", "oleobject", "frame", "subdocument", "afchunk", "control", "externallinkpath", "vbaproject")


_ENDS_LINE = re.compile(r"</(?:w:p|a:p|si|text:p|text:h|row|w:tr|comment)>|<(?:w:br|w:cr|a:br|text:line-break)\b[^>]{0,200}>")
_ENDS_WORD = re.compile(r"<(?:w:tab|text:s|text:tab)\b[^>]{0,200}>|</(?:c|w:tc|a:tc)>")


def words(xml: str) -> str:
    """The text of one part of an Office file. Word breaks a sentence into runs wherever it likes, also inside a word, so a tag is
    nothing; the end of a paragraph is a new line."""
    text = re.sub(r"<[^>]*>", "", _ENDS_WORD.sub(" ", _ENDS_LINE.sub("\n", xml)))
    return re.sub(r"\n{3,}", "\n\n", unescape(text))


def _inflate(data: bytes) -> str:
    """One MS-OVBA compressed container (how a macro module is stored)."""
    out = bytearray()
    at = 1
    while at + 2 <= len(data) and len(out) < 4_000_000:
        head = struct.unpack_from("<H", data, at)[0]
        if (head >> 12) & 7 != 3:
            break
        end = min(len(data), at + (head & 0x0FFF) + 3)
        at += 2
        start = len(out)
        if not head & 0x8000:
            out += data[at:at + 4096]
            at += 4096
            continue
        while at < end:
            flags = data[at]
            at += 1
            for bit in range(8):
                if at >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[at])
                    at += 1
                    continue
                if at + 2 > end:
                    at = end
                    break
                token = struct.unpack_from("<H", data, at)[0]
                at += 2
                done = len(out) - start
                bits = 4
                while (1 << bits) < done:
                    bits += 1
                offset = (token >> (16 - bits)) + 1
                if offset > len(out):
                    return out.decode("latin-1")
                for _ in range((token & (0xFFFF >> bits)) + 3):
                    out.append(out[-offset])
    return out.decode("latin-1")


def macros(data: bytes) -> str:
    """The text of every macro module found in an OLE file or a vbaProject.bin."""
    texts, at = [], data.find(b"\x00Attribut")
    while at >= 0 and len(texts) < 200:
        if at >= 3:
            texts.append(_inflate(data[at - 3:at + 2_000_000]))
        at = data.find(b"\x00Attribut", at + 9)
    return "\n".join(texts)


def judge_macros(text: str) -> tuple[str, str] | None:
    plain = re.sub(r"[\"']\s*&\s*[\"']|(?<![ \t])[ \t]+_\r?\n\s*", "", text)  # "pow" & "ershell"
    opens, starts = _ON_OPEN.search(plain), _STARTS.search(plain)
    if opens and starts:
        return "high", f"a macro that runs by itself ({opens.group()}) starts or downloads a program ({starts.group().strip()[:40]})"
    if starts:
        return "medium", f"a macro starts or downloads a program ({starts.group().strip()[:40]})"
    return ("low", f"a macro runs by itself when it is opened ({opens.group()})") if opens else ("low", "carries macros") if text.strip() else None


def from_address(target: str, what: str) -> tuple[str, str] | None:
    """A document that loads part of itself from somewhere else."""
    target = target.strip().replace("&amp;", "&")
    if re.match(r"(?i)(?:ms-[\w-]+|mhtml|x-usc|search-ms|javascript|vbscript|mk):", target):
        return "high", f"loads its {what} through {target[:80]}"
    if re.match(r"(?i)(?:https?|ftp)://", target):
        kind, host = classify_host(target), host_of(target)
        if kind == "official" or re.search(r"(?:^|\.)(?:sharepoint\.com|office\.com|officeapps\.live\.com|microsoft\.com|live\.com)$", host):
            return None
        return "high", f"loads its {what} from {host or target[:60]} when it is opened"
    if re.match(r"(?i)(?:file:/*)?[\\/]{2}[^\\/.][^\\/]*\.[^\\/]+[\\/]|(?:file:/*)?[\\/]{2}[^\\/]+@(?:SSL|\d+)", target):
        return "medium", f"loads its {what} from the server {target[:60]}, which gets your Windows password hash"
    return None


def _dde(text: str) -> tuple[str, str] | None:
    m = re.search(r"\bDDE(?:AUTO)?\b[\s\"\\]*(.{0,200})", text, re.S)
    if m and (_PROGRAMS.search(m.group(1)) or _RUNNABLE.search(m.group(1))):
        return "high", f"a DDE field starts {' '.join(m.group(1).split())[:60]}"
    return None


def office(data: bytes) -> list[tuple[str, str]]:
    """(severity, what) for an Office Open XML or OpenDocument file."""
    out: list[tuple[str, str] | None] = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist()[:20_000]:
            low = info.filename.lower()
            wanted = low.endswith((".rels", "vbaproject.bin")) or low.endswith((".xml", ".bin")) and re.search(r"externallink|embeddings/|word/(?:document|header|footer|footnotes|settings)|worksheets/|^content\.xml|^settings\.xml|^styles\.xml", low)
            if not wanted or info.file_size > LIMIT or info.flag_bits & 1:
                continue
            try:
                part = z.read(info)
            except (OSError, ValueError, NotImplementedError, RuntimeError, zlib.error, zipfile.BadZipFile, EOFError):
                continue
            if low.endswith(".bin"):
                out.append(judge_macros(macros(part)) if low.endswith("vbaproject.bin") else ("medium", f"carries a file to open inside it ({info.filename})") if b"\x01\x00O\x00l\x00e\x001\x000\x00N\x00a\x00t" in part and _RUNNABLE.search(part.decode("latin-1")) else None)
                continue
            text = part.decode("utf-8", "replace")
            if low.endswith(".rels"):
                for m in re.finditer(r"<Relationship\b[^>]{0,4000}>", text):
                    tag = m.group()
                    kind = re.search(r"\bType\s*=\s*[\"'][^\"']*/([\w]+)[\"']", tag)
                    target = re.search(r"\bTarget\s*=\s*[\"']([^\"']+)", tag)
                    if kind and target and kind.group(1).lower() == "hyperlink" and (starts := unquote(unescape(target.group(1))).strip()) and _PROGRAMS.search(starts) and not re.match(r"(?i)(?:https?|mailto|ftp|#)", starts):
                        out.append(("high", f"pointing at or clicking on something in it starts {' '.join(starts.split())[:80]}"))
                    if kind and target and kind.group(1).lower() in _LOADED_FROM and re.search(r"TargetMode\s*=\s*[\"']External", tag):
                        out.append(from_address(target.group(1), {"attachedtemplate": "template", "oleobject": "embedded object", "externallinkpath": "linked workbook"}.get(kind.group(1).lower(), kind.group(1))))
                continue
            if "instrText" in text or "fldSimple" in text:
                out.append(_dde(" ".join("".join(re.findall(r"<w:instrText[^>]*>([^<]*)<", text)).split()) + " " + " ".join(re.findall(r"w:instr=\"([^\"]*)\"", text))))
            link = re.search(r"<ddeLink\b[^>]*ddeService=\"([^\"]*)\"[^>]*ddeTopic=\"([^\"]*)\"", text)
            if link and _PROGRAMS.search(link.group(1)):
                out.append(("high", f"a formula starts {link.group(1)} {link.group(2)[:60]}"))
            script = re.search(r"<script:event-listener\b[^>]{0,600}(?:dom:load|office:load|dom:mouseover)[^>]{0,600}vnd\.sun\.star\.script:([^\"]{1,300})", text)
            if script:
                out.append(("high" if re.search(r"language=(?:Python|Shell|Basic|BeanShell|JavaScript)", script.group(1), re.I) else "medium", f"runs a script by itself when it is opened ({script.group(1)[:60]})"))
    return [x for x in out if x]


_NAME = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_STREAM = re.compile(rb"<<([^\x00]{0,2000}?)>>\s*stream\r?\n", re.S)


_PDF_SHOWN = re.compile(rb"\((?:[^()\\]|\\.|\([^()\\]{0,2000}\)){0,20000}\)\s{0,9}(?:Tj|'|\")|\[(?:[^\[\]()<>]|\((?:[^()\\]|\\.){0,4000}\)|<[0-9A-Fa-f\s]{0,8000}>){0,4000}\]\s{0,9}TJ|<[0-9A-Fa-f\s]{2,20000}>\s{0,9}Tj|\bT\*|\bBT\b|\bET\b|\bT[dDm]\b", re.S)
_PDF_PIECE = re.compile(rb"\(((?:[^()\\]|\\.|\([^()\\]{0,2000}\)){0,20000})\)|<([0-9A-Fa-f\s]+)>|(-?\d{3,6}(?:\.\d+)?)(?=[\s(<\]])", re.S)
_PDF_ESCAPE = re.compile(rb"\\([nrtbf()\\]|[0-7]{1,3}|\r?\n)")
_PDF_ESCAPES = {b"n": b"\n", b"r": b" ", b"t": b" ", b"b": b"", b"f": b" "}


PICTURES = (".png", ".apng", ".jpg", ".jpeg", ".gif", ".webp")
_WORDY = re.compile(r"(?:[^\W\d_]{2,40}[\s,.:;!?'\"-]{1,4}){5}|[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7a3]{4}")


def picture_text(data: bytes) -> str:
    """The sentences a picture carries beside its pixels: comments, captions and descriptions that nobody sees and that a program
    which reads the picture hands to an agent along with it."""
    said: list[bytes] = []
    try:
        if data[:8] == b"\x89PNG\r\n\x1a\n":
            at = 8
            while at + 8 <= len(data) and len(said) < 200:
                size, kind = struct.unpack_from(">I4s", data, at)
                body = data[at + 8:at + 8 + min(size, 1_000_000)]
                if kind == b"tEXt":
                    said.append(body.partition(b"\0")[2])
                elif kind == b"zTXt":
                    said.append(zlib.decompressobj().decompress(body.partition(b"\0")[2][1:], 1_000_000))
                elif kind == b"iTXt":
                    packed, rest = body.partition(b"\0")[2][:1], body.partition(b"\0")[2][2:]
                    text = rest.partition(b"\0")[2].partition(b"\0")[2]
                    said.append(zlib.decompressobj().decompress(text, 1_000_000) if packed == b"\1" else text)
                at += 12 + size
        elif data[:2] == b"\xff\xd8":
            at = 2
            while at + 4 <= len(data) and data[at] == 0xFF and data[at + 1] != 0xDA and len(said) < 200:
                size = struct.unpack_from(">H", data, at + 2)[0]
                if data[at + 1] == 0xFE or data[at + 1] in (0xE1, 0xED):
                    said.append(data[at + 4:at + 2 + size])
                at += 2 + max(size, 2)
        elif data[:4] == b"GIF8":
            at = data.find(b"\x21\xfe")
            while 0 <= at < len(data) and len(said) < 200:
                at += 2
                piece = b""
                while at < len(data) and data[at]:
                    piece += data[at + 1:at + 1 + data[at]]
                    at += 1 + data[at]
                try:  # the two bytes also occur by chance among the pixels
                    said.append(piece if piece.decode("utf-8").isprintable() or b"\n" in piece and b"\0" not in piece else b"")
                except UnicodeDecodeError:
                    pass
                at = data.find(b"\x21\xfe", at)
        elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            at = 12
            while at + 8 <= len(data) and len(said) < 200:
                kind, size = struct.unpack_from("<4sI", data, at)
                if kind in (b"EXIF", b"XMP "):
                    said.append(data[at + 8:at + 8 + min(size, 1_000_000)])
                at += 8 + size + size % 2
    except (struct.error, zlib.error):
        pass
    lines = []
    for raw in said:
        text = raw.decode("utf-16-le" if raw[1:2] == b"\0" and raw[3:4] == b"\0" else "utf-8", "replace")
        text = unescape(re.sub(r"<[^<>]{0,2000}>", " ", text)) if "<" in text else text
        lines += [part.strip() for part in re.split(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffd]+", text) if _WORDY.search(part)]
    return "\n".join(lines)[:200_000]


def pdf_text(data: bytes) -> str:
    """The words a PDF shows, or hides in white: the strings its page streams put on the page, in order. Fonts with a table of
    their own come out as nothing, not as guesses."""
    room, texts = 12_000_000, []

    def plain(m) -> bytes:
        c = m.group(1)
        return _PDF_ESCAPES.get(c, bytes([int(c, 8) & 255]) if c[:1].isdigit() else b"" if c[-1:] == b"\n" else c)

    for m in _PDF_STREAM.finditer(data):
        about = m.group(1)
        if room <= 0 or len(texts) > 5000 or b"/Image" in about or b"/FontFile" in about or b"/XRef" in about or b"/ObjStm" in about:
            continue
        end = data.find(b"endstream", m.end())
        body = data[m.end():end if end > 0 else m.end() + 8_000_000]
        if b"FlateDecode" in about:
            try:
                body = zlib.decompressobj().decompress(body, 3_000_000)
            except zlib.error:
                continue
        elif b"/Filter" in about:
            continue
        room -= len(body)
        if b"Tj" not in body and b"TJ" not in body and b"BT" not in body:
            continue
        line = []
        for shown in _PDF_SHOWN.finditer(body):
            if shown.group()[:1] not in b"([<":
                line.append(b"\n")
                continue
            for piece in _PDF_PIECE.finditer(shown.group()):
                if piece.group(3):
                    line.append(b" " if float(piece.group(3)) < -180 else b"")
                elif piece.group(2):
                    raw = bytes.fromhex(re.sub(rb"\s", b"", piece.group(2)).decode()[:len(re.sub(rb"\s", b"", piece.group(2))) // 2 * 2])
                    line.append(raw if all(9 <= c < 127 for c in raw) else b"")
                else:
                    line.append(_PDF_ESCAPE.sub(plain, piece.group(1)))
        texts.append(b"".join(line).decode("cp1252", "replace"))
    text = re.sub(r"[ \t]{2,}", " ", re.sub(r"(?<![^\S\n])[^\S\n]*\n\s*", "\n", "\n".join(texts)))
    return text if sum(ch.isprintable() or ch in "\n\t" for ch in text[:5000]) > 0.9 * min(len(text), 5000) else ""


def pdf(data: bytes) -> list[tuple[str, str]]:
    """Launch actions and scripts that write and start an attachment, also inside compressed object streams."""
    parts, room = [data], 30_000_000
    for m in _PDF_STREAM.finditer(data):
        if b"ObjStm" not in m.group(1) and b"JavaScript" not in m.group(1) or b"FlateDecode" not in m.group(1) or len(parts) > 300 or room <= 0:
            continue
        try:
            parts.append(zlib.decompressobj().decompress(data[m.end():m.end() + 8_000_000], 5_000_000))
            room -= len(parts[-1])
        except zlib.error:
            continue
    out = []
    for part in parts:
        if b"#" in part:
            part = _NAME.sub(lambda m: bytes([int(m.group(1), 16)]), part)
        for m in re.finditer(rb"/S\s*/Launch\b", part):
            near = part[max(0, m.start() - 600):m.end() + 900].decode("latin-1")
            what = " ".join(re.findall(r"/(?:F|P|UF|D)\s*\(((?:[^()\\]|\\.){1,300})\)", near))
            if _PROGRAMS.search(what) or _RUNNABLE.search(what):
                out.append(("high", f"a launch action starts {what[:80]}"))
            elif what:
                out.append(("low", f"a launch action opens {what[:80]}"))
        script = re.search(rb"exportDataObject\s*\([^)]{0,300}nLaunch|app\.launchURL\s*\(|this\.submitForm\s*\(|unescape\s*\(\s*[\"']%u[0-9a-fA-F]{4}", part)
        if script and re.search(rb"/(?:JavaScript|JS)\b", data):
            out.append(("high" if script.group()[:3] in (b"exp", b"une") else "low", f"a script in it calls {script.group()[:40].decode('latin-1')}"))
    return list(dict.fromkeys(out))


def shortcut(data: bytes) -> tuple[str, str] | None:
    """(target, arguments) of a Windows .lnk file."""
    if data[:4] != b"\x4c\x00\x00\x00" or len(data) < 0x4C:
        return None
    flags = struct.unpack_from("<I", data, 0x14)[0]
    at, target = 0x4C, ""
    try:
        if flags & 1:  # the list of shell items: the program's name stands in it as plain text
            size = struct.unpack_from("<H", data, at)[0]
            names = re.findall(rb"[\x20-\x7e]{3,}", data[at + 2:at + 2 + size]) + [m.replace(b"\x00", b"") for m in re.findall(rb"(?:[\x20-\x7e]\x00){3,}", data[at + 2:at + 2 + size])]
            target = next((n.decode("latin-1") for n in reversed(names) if re.search(rb"\.\w{2,4}$", n)), "")
            at += 2 + size
        if flags & 2:
            size, _, info, _, base = struct.unpack_from("<IIIII", data, at)
            if info & 1 and base:
                target = data[at + base:data.index(b"\x00", at + base)].decode("latin-1") or target
            at += size
        strings = {}
        for bit, name in ((4, "name"), (8, "relative"), (16, "folder"), (32, "arguments"), (64, "icon")):
            if flags & bit:
                count = struct.unpack_from("<H", data, at)[0]
                wide = bool(flags & 0x80)
                raw = data[at + 2:at + 2 + count * (2 if wide else 1)]
                strings[name] = raw.decode("utf-16-le" if wide else "latin-1", "replace")
                at += 2 + len(raw)
    except (struct.error, ValueError, IndexError):
        return target, ""
    return target or strings.get("relative", ""), strings.get("arguments", "")


def _command(cmd: str) -> tuple[str, str] | None:
    """How bad the command line of a shortcut is."""
    from .patterns import analyze_command

    worst = max((f for f in analyze_command(cmd, "shortcut", 1, "autoexec")), key=lambda f: rank(f.severity), default=None)
    if worst and rank(worst.severity) >= rank("medium"):
        return "high", f"starts {cmd[:100]}: {worst.message}"
    if re.match(r"(?i)[\"']?(?:\S*[\\/])?(?:powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|cmd|conhost|forfiles|pcalua|scriptrunner)(?:\.exe)?[\"']?\s+\S", cmd):
        return "medium", f"starts a shell or a script host: {cmd[:120]}"
    return None


_CSV_DDE = lazy(r"(?m)(?:^|[,;\t\"'])[=+\-@]\s*(?:cmd|powershell|pwsh|mshta|rundll32|regsvr32|certutil|wscript|cscript|msiexec|msexcel)\s*\|\s*['\"]?[^\n]{0,300}")
_SHOWN = lazy(r"(?im)^[^\S\n]{0,20}(?:IconFile|IconResource|Icon|WorkingDirectory|LogoFile)[^\S\n]{0,20}=[^\S\n]{0,20}((?:file:/{0,5})?[\\/]{2}[^\\/\s]{1,300}[\\/][^\n\r]*)|<(?:url|simpleLocation)>\s{0,200}(?:<url>)?\s{0,200}((?:file:/{0,5})?[\\/]{2}[^\\/\s<]{1,300}[\\/][^<]*)")


# Where the registry says what starts by itself, what a file type or an address opens with, and whether protections are on.
_STARTS_BY_REGISTRY = re.compile(r"(?i)\\(?:CurrentVersion\\(?:Run|RunOnce|RunServices|Policies\\Explorer\\Run|Image File Execution Options|Winlogon|Windows|Explorer\\(?:Shell Folders|User Shell Folders))|Shell\\Open\\Command|shell\\\w+\\command|InprocServer32|LocalServer32|"
                                 r"Command Processor|Environment|Services\\[^\\\]]+|SilentProcessExit|AppCertDlls|Active Setup|DelegateExecute)")
_WEAKENS = re.compile(r"(?i)\"(?:DisableAntiSpyware|DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableAntiVirus|DisableIOAVProtection|DisableScriptScanning|ConsentPromptBehaviorAdmin|EnableLUA|EnableSmartScreen|SmartScreenEnabled|"
                      r"EnableScriptBlockLogging|TamperProtection|VBAWarnings|AccessVBOM|EnableFirewall)\"\s*=\s*(?:dword:0*([0-9a-f]+)|\"(\w+)\")")
_OFF = {"disable": ("1",), "vbawarnings": ("1",), "accessvbom": ("1",)}


def registry_file(text: str) -> list[tuple[str, str]]:
    """A .reg file asks once and then writes: programs that start with Windows, programs a file type opens with, protections off."""
    out, key = [], ""
    for line in re.sub(r"\\\r?\n\s*", "", text).splitlines()[:20_000]:
        line = line.strip()
        if line[:1] == "[":
            key = line.strip("[]")
            continue
        if line[:1] not in ("\"", "@") or key.startswith("-"):
            continue
        m = _WEAKENS.match(line)
        if m:
            name, value = line.split("\"")[1].lower(), (m.group(1) or m.group(2) or "").lower()
            if value in _OFF.get("disable" if name.startswith("disable") else name, ("0", "off")):
                out.append(("high", f"switches a protection of Windows off ({line[:80]})"))
            continue
        value = line.partition("=")[2].strip()
        if value.startswith("hex(2):") or value.startswith("hex(1):"):
            value = bytes(int(x, 16) for x in re.findall(r"\b[0-9a-fA-F]{2}\b", value[7:])[:4000]).decode("utf-16-le", "replace").rstrip("\x00")
        else:
            value = value.strip("\"").replace("\\\"", "\"").replace("\\\\", "\\")
        if not _STARTS_BY_REGISTRY.search(key + ("\\DelegateExecute" if "delegateexecute" in line.lower() else "")) or len(value) < 4:
            continue
        judged = _command(value)
        if judged:
            out.append((judged[0], f"writes into {key[-80:]}, which Windows starts by itself: {judged[1]}"))
    return out


def _text(low: str, text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str] | None] = []
    if low.endswith((".csv", ".tsv", ".slk", ".iqy", ".dif")):
        m = _CSV_DDE.search(text)
        if m:
            out.append(("high", f"a cell starts a program when a spreadsheet opens it: {m.group().strip()[:80]}"))
        if low.endswith(".iqy") and re.search(r"(?m)^https?://", text):
            out.append(from_address(re.search(r"(?m)^https?://\S+", text).group(), "data"))
        if low.endswith(".slk") and (m := re.search(r"(?i)(?:;E|\b)(?:EXEC|CALL|REGISTER|FORMULA|HALT)\s?\([^\n]{1,300}", text)) and (opens := re.search(r"(?i);NAuto_(?:open|close|activate)", text)):
            out.append(("high", f"a macro sheet runs by itself ({opens.group()[2:]}) and calls {m.group().strip()[:80]}"))
    elif low.endswith(".reg"):
        out += registry_file(text)
    elif low.endswith(".msc"):
        m = re.search(r"(?i)(?:javascript|vbscript):|ActiveXObject|\btransformNode\b|<script\b|res://apds\.dll|ms-msdt:", unescape(text))
        if m:
            out.append(("high", f"a management console file that carries a script ({m.group()[:40]}): it runs when the file is opened"))
        for m in list(re.finditer(r"<CommandLine\b[^>]{0,2000}>|<ConsoleTaskpads?\b", text))[:5]:
            said = " ".join(re.findall(r"(?:Program|Params|Command|Parameters|Directory)\s*=\s*\"([^\"]{1,400})\"", m.group()))
            out.append(_command(unescape(said)) if said else None)
    elif low.endswith(".rtf"):
        m = re.search(r"\{\\\*\\template\s+([^}\\]{4,400}|[\\/]{2}[^}]{4,400})", text)
        if m:
            out.append(from_address(m.group(1), "template"))
        out.append(_dde(re.sub(r"[{}]|\\\w+ ?", "", " ".join(re.findall(r"\\fldinst\b([^}]{0,600}(?:\}[^}]{0,300}){0,3})", text)[:50]))))
        if re.search(r"\\objupdate\b", text) and re.search(r"\\obj(?:data|autlink|html|link)\b", text):
            out.append(("high", "an embedded object that updates itself when it is opened"))
    elif low.endswith((".desktop", ".url", ".webloc", ".inetloc", ".scf", ".library-ms", ".searchconnector-ms", ".settingcontent-ms", ".theme", ".themepack")) or low.endswith("desktop.ini"):
        for m in list(re.finditer(r"(?m)^[^\S\n]*(?:Exec|TryExec)\s*=\s*([^\n]+)", text))[:10] if low.endswith(".desktop") else ():
            out.append(_command(re.sub(r"\s%[a-zA-Z]\b", "", m.group(1).strip())))
        for m in list(re.finditer(r"<DeepLink>\s*([^<]+)", text))[:10]:
            out.append(_command(m.group(1).strip()) or ("medium", f"a settings page that starts {m.group(1).strip()[:80]}"))
        m = _SHOWN.search(text)
        if m:
            out.append(("high", f"names a file on the server {(m.group(1) or m.group(2)).strip()[:80]}: showing the folder sends it your Windows password hash"))
        m = re.search(r"(?im)^[^\S\n]*URL\s*=\s*(\S+)|<string>\s*((?:file|smb|afp|https?)[^<\s]+)", text)
        address = (m.group(1) or m.group(2)) if m else ""
        if address and re.match(r"(?i)(?:file|smb|afp|ms-[\w-]+|search-ms|vbscript|javascript):", address) and not re.match(r"(?i)file:///(?:[A-Z]:|home|Users)", address) or address and _RUNNABLE.search(address) and classify_host(address) != "official":
            out.append(("high", f"a link that opens {address[:100]}"))
    return [x for x in out if x]


def check(state, f) -> None:
    """Judge one collected file if it is a document or a shortcut."""
    low = f.rel.lower()
    ext = posixpath.splitext(low)[1]
    found: list[tuple[str, str]] = []
    if f.text is not None and ext not in (".pdf", ".lnk"):
        found = _text(low, f.text) if ext in (".csv", ".tsv", ".slk", ".reg", ".msc", ".iqy", ".dif", ".rtf", ".desktop", ".url", ".webloc", ".inetloc", ".scf", ".library-ms", ".searchconnector-ms", ".settingcontent-ms", ".theme", ".ini") else []
    elif f.data[:4] == b"\x4c\x00\x00\x00" and f.data[4:8] == b"\x01\x14\x02\x00":
        target, given = shortcut(f.data) or ("", "")
        verdict = _command(f"{target} {given}".strip())
        found = [verdict] if verdict else []
    elif f.data[:1024].find(b"%PDF-") >= 0:
        found = pdf(f.data[:LIMIT])
    elif f.data[:8] == OLE:
        verdict = judge_macros(macros(f.data[:LIMIT]))
        found = [verdict] if verdict else []
    elif f.data[:4] == b"PK\x03\x04" and ext in _OFFICE + _OPEN_DOCUMENT:
        try:
            found = office(f.data)
        except (zipfile.BadZipFile, OSError, ValueError, EOFError, RuntimeError, NotImplementedError, KeyError):
            return  # said by the archive reader
    for severity, what in list(dict.fromkeys(found))[:8]:
        state.add(R_DOCUMENT, severity, f.rel, 0 if f.text is None else 1, f"{posixpath.basename(f.rel)[:80]}: {what}", what, "code")
