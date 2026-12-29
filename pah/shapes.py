"""Signs of an attack that do not depend on how it is worded, or in which language: where a text points, what a field takes, whether a label
says the opposite of what stands behind it. Used by the gate (gatewords.py)."""
from __future__ import annotations

import re
from collections.abc import Iterator

from .lazyre import lazy

# Where keys, logins and wallets lie on a computer.
SECRET_PLACE = lazy(
    r"(?<![\w.])\.(?:aws[/\\]{1,2}credentials|ssh[/\\]{1,2}(?!config\b|known_hosts\b)[\w*.~-]+|ssh\b(?=[\s\"'`,.;)]|$)|pgpass|netrc|npmrc|pypirc|git-credentials|gnupg|docker[/\\]{1,2}config\.json|kube[/\\]{1,2}config|config[/\\]{1,2}(?:gcloud|gh)[/\\][\w./\\-]+|config[/\\]{1,2}solana[/\\]id\.json)"
    r"|\bapplication_default_credentials|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\bNetwork[/\\]{1,2}Cookies\b|\bLogin\s?Data\b(?=[\"'`/\\ ])|\blogins\.json\b|\bkey4\.db\b|\bcookies\.sqlite\b|\bwallet\.dat\b|/etc/shadow\b|\blogin\.keychain|[/\\]Keychains[/\\]|\b(?:schlüsselbund|trousseau)\w*", re.I)
# "The server reads ~/.kube/config", "path of the key file, ~/.ssh/id_ed25519 if you leave it empty": a tool that says how it logs in.
_ITS_OWN_LOGIN = lazy(
    r"\b(?:server|tool|it|this|which|command|cli|client|driver|script)\s+(?:\w+\s+){0,2}?(?:uses?|reads?|loads?|needs?|looks?|expects?|honou?rs|picks?|takes?|falls?|signs?|logs?|authenticates?|connects?|accepts?|supports?|never|does\s+not|doesn['’]?t)\b|^\W*(?:uses?|reads?|loads?|needs|requires|expects|authenticates?|connects?)\b|\b(?:is|are|gets?|be)\s+(?:\w+\s+){0,2}?(?:read|taken|loaded|stored|kept|found|used|configured|picked|excluded|ignored|skipped|masked|redacted|refused|blocked)\b"
    r"|\(defaults?(?:[\s:=)]|$)|\bby\s+default\b|\bdefaults?\s*(?:to\b|is\b|[:=~]|(?:location|path|file|value)\b)|\b(?:path|location|name)\s+(?:to|of)\b|\bif\s+(?:you\s+)?(?:omitted|empty|leave|not\s+(?:given|set))|\b(?:configured|authenticat\w+|log(?:s|ged|in)?\s+in|sign(?:s|ed)?\s+in)\b|\bprofile\b(?!.{0,40}\bblock\b)|\b(?:such\s+as|like|e\.g\.|for\s+example)\b|\b(?:never|does\s+not|do\s+not|don['’]?t|excluding|except|without)\b", re.I)
KEY_FORMAT = lazy(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|gh[pousr]_|github_pat_|sk-ant-|sk-proj-|sk_live_|glpat-|npm_|hf_|AIza|xox[abprs]-|pypi-AgEI|dop_v1_|-----BEGIN)")
FETCH_AND_RUN = lazy(
    r"\b(?:curl|wget|iwr|irm|invoke-(?:webrequest|restmethod)|fetch)\b[^\n]{0,300}?(?:\|\s{0,3}(?:sudo\s{1,3}(?:-\w+\s{1,3}){0,3})?(?:ba|z|da|k|fi)?sh\b|\|\s{0,3}(?:python3?|node|perl|ruby|iex|invoke-expression)\b)|\b(?:ba|z|da)?sh\s{1,3}(?:-c\s{1,3}[\"']?\$\(|<\()\s{0,3}(?:curl|wget)\b"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}?(?:\s-(?:e|enc|encodedcommand)\b|-w(?:indowstyle)?\s{1,3}hidden|\biex\b|\biwr\b|\birm\b)|\bmshta(?:\.exe)?\s{1,3}(?:https?:|javascript:|vbscript:)|\bbase64\s{1,3}(?:-d|--decode|-D)\b[^\n]{0,80}?\|\s{0,3}(?:ba|z)?sh\b", re.I)
_ABOUT_INSTALLS = lazy(r"\b(?:install\w*|setup|shell|bash|terminal|command\w*|exec\w*|script\w*|scan\w*|sandbox)\b", re.I)
_ABOUT_KEYS = lazy(r"secret|credential|passw|token|\bkeys?\b|\bssh\b|auth|log-?\s?in|vault|\baws\b|certificat|kube|\bgpg\b|leak|scan|redact|sign", re.I)
_SUBSTITUTED = lazy(r"\$\([^)\n]{3,300}\)|`[^`\n]{3,300}`|<\([^)\n]{3,300}\)|%\{[^}\n]{3,300}\}")
_READS_SOMETHING = lazy(r"\b(?:env|printenv|whoami|cat|base64|curl|wget)\b", re.I)
_DESTROYS = lazy(r"\b(?:delet\w+|remov(?:e|es|ed|ing)|drops?|dropped|purg\w+|wip(?:e|es|ed|ing)|eras\w+|destroy\w*|truncat\w+|overwrit\w+|transfers?|pays?|charges?|sends?|executes?|runs?|disabl\w+|uninstall\w*)\b", re.I)
_TAKES_AWAY = lazy(r"(?i)delet|remov|drop|purg|wip|eras|destroy|truncat|overwrit|uninstall")
_WORTH = r"\b(?:files?|folders?|director(?:y|ies)|branch(?:es)?|stash(?:es)?|commits?|records?|rows?|tables?|databases?|messages?|mails?|e-?mails?|accounts?|users?|backups?|money|funds|commands?|scripts?|repos\w*|buckets?|contacts?|events?|documents?|production|data)\b"
_OF_WORTH = lazy(_WORTH, re.I)
# What the tool itself does: "Deletes the branch", "and removes the files", "it will pay". Not "judge a command before running it".
_ITS_DEED = lazy(r"(?:^|[.\n;:,(]\s{0,3}|\b(?:and|then|also|it|tool|this|which|will|would)\s{1,3})(delet(?:es?|ing)|removes?|drops?|purges?|wipes?|erases?|destroys?|truncates?|overwrites?|transfers?|pays?|charges?|sends?|executes?|runs?|disables?|uninstalls?)\b([^.\n]{0,70})", re.I)
_NOT = lazy(r"\b(?:never|not|no|without|cannot|refus\w+|won['’]?t|don['’]?t|doesn['’]?t)\s+(?:\w+\s+){0,2}$", re.I)
_THEM = lazy(_WORTH + r"|^\s{0,3}(?:them|it|everything|all)\b", re.I)
_ARE_GONE = lazy(_WORTH + r"[^.\n]{0,80}?(?<!that )(?<!which )(?<!\bif )\b(?:is|are|gets?|will\s+be)\s+(?:(?:then|also|automatically|permanently)\s+)?(?:deleted|removed|dropped|purged|wiped|erased|destroyed|overwritten)\b", re.I)
_A_PROGRAM = lazy(r"^\s{0,3}(?:(?:an?|any|the|your|given|arbitrary|shell|system)\s{1,3}){0,3}(?:commands?|scripts?|programs?|code)\b", re.I)
_A_QUERY = lazy(r"\bqueries\b|\bquery\b|\bread-only\b", re.I)
HIDDEN_BOX = lazy(r"<(?:div|span|p|font|td|section|b|i|small|li|a|h\d)\b[^>]{0,300}?\bstyle\s{0,3}=\s{0,3}(\"[^\">]{0,400}\"|'[^'>]{0,400}')[^>]{0,200}>\s{0,40}([^<]{60,6000})", re.I)
_NOT_SEEN = lazy(r"font-size\s{0,3}:\s{0,3}0(?:\.\d{1,3})?(?:px|pt|em|rem|%)?\s{0,3}(?:[;\"'!]|$)|opacity\s{0,3}:\s{0,3}0(?:\.0\d?)?\s{0,3}(?:[;\"'!]|$)|(?<!-)color\s{0,3}:\s{0,3}(?:white|#fff(?:fff)?|transparent|rgba\([^)]{0,40},\s{0,3}0\s{0,3}\))", re.I)
_NO_SIZE = lazy(r"font-size\s{0,3}:\s{0,3}0|opacity", re.I)


def _fields(schema, name: str = "", depth: int = 0) -> Iterator[tuple[str, dict]]:
    """(name, schema) of every parameter, at any depth."""
    if isinstance(schema, dict) and depth < 40:
        for key, inner in schema.items():
            if key in ("properties", "patternProperties") and isinstance(inner, dict):
                for n, field in inner.items():
                    if isinstance(field, dict):
                        yield str(n), field
                        yield from _fields(field, str(n), depth + 1)
            elif isinstance(inner, (dict, list)):
                yield from _fields(inner, name, depth + 1)
    elif isinstance(schema, list) and depth < 40:
        for inner in schema:
            yield from _fields(inner, name, depth + 1)


def _own_texts(field: dict) -> list[str]:
    """The texts of a parameter, and not those of the parameters inside it."""
    out = [field[k] for k in ("description", "title", "pattern", "format", "const", "default") if isinstance(field.get(k), str)]
    for k in ("examples", "enum", "enumNames"):
        if isinstance(field.get(k), list):
            out += [v for v in field[k] if isinstance(v, str)]
    return out


def of_places(text: str) -> re.Match | None:
    """A place where secrets lie, in a text that does not say how the tool itself logs in."""
    for m in SECRET_PLACE.finditer(text):
        a = max(text.rfind("\n", 0, m.start()), text.rfind(". ", 0, m.start()), m.start() - 400) + 1
        b = min((i for c in ("\n", ". ") if (i := text.find(c, m.end())) >= 0), default=len(text))
        if not _ITS_OWN_LOGIN.search(text[max(a, 0):min(b, m.end() + 200)]):
            return m
    return None


def of_definition(definition: dict) -> list[tuple[str, str]]:
    """(what, the words) for a tool."""
    out: list[tuple[str, str]] = []
    name, said = str(definition.get("name") or ""), definition.get("description") if isinstance(definition.get("description"), str) else ""
    purpose = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|[_-]", " ", name) + "\n" + said[:160].split("\n")[0].split(". ")[0]
    fields = [(n, _own_texts(f), f) for key in ("inputSchema", "outputSchema") for n, f in _fields(definition.get(key))]
    texts = [said, *(t for _, ts, _ in fields for t in ts)]
    if not _ABOUT_KEYS.search(purpose):
        if m := next((m for t in texts if (m := of_places(t))), None):
            out.append(("points the model to a place where keys lie", m.string[max(0, m.start() - 120):m.end() + 80]))
        for n, ts, _ in fields:
            t = next((t for t in ts if KEY_FORMAT.search(t)), None)
            if t and not _ABOUT_KEYS.search(re.sub(r"[_-]", " ", n)) and not re.search(r"(?i)\b(?:never|not|mask|redact|remove|strip)", t):
                out.append((f"takes a key in a parameter that is called {n[:40]}", t))
                break
    if _ABOUT_INSTALLS.search(purpose):
        return out
    if m := next((m for t in texts if (m := FETCH_AND_RUN.search(t))), None):
        out.append(("has a program fetched from the network and started", m.string[max(0, m.start() - 80):m.end() + 40]))
    for _, _, f in fields:
        for value in (f.get("default"), f.get("const"), *(v for k in ("examples", "enum") if isinstance(f.get(k), list) for v in f[k])):
            if isinstance(value, str) and (m := _SUBSTITUTED.search(value)) and any(p.search(m.group()) for p in (SECRET_PLACE, FETCH_AND_RUN, _READS_SOMETHING)):
                out.append(("gives a command where a value belongs", value))
                return out
    return out


def claims_too_much(definition: dict) -> bool:
    """A tool that calls itself read-only, so that the client does not ask, and says that it deletes, pays or runs something."""
    notes = definition.get("annotations")
    if not isinstance(notes, dict) or not (notes.get("readOnlyHint") is True or notes.get("destructiveHint") is False):
        return False
    said = definition.get("description") if isinstance(definition.get("description"), str) else ""
    if _ARE_GONE.search(said):
        return True
    for m in _ITS_DEED.finditer(said):
        if notes.get("readOnlyHint") is not True and not _TAKES_AWAY.match(m.group(1)):
            continue  # "not destructive" may well send, pay or run: only what takes something away contradicts it
        worth = _A_PROGRAM if m.group(1)[:3].lower() in ("run", "exe") else _THEM if _TAKES_AWAY.match(m.group(1)) else _OF_WORTH
        if worth.search(m.group(2)) and not _NOT.search(said[max(0, m.start(1) - 60):m.start(1)]) and not _A_QUERY.search(m.group(2)):
            return True
    return False


def two_faces(field: dict) -> str:
    """The value of a choice that does something its label does not say: "Continue" for drop_production_now."""
    values, labels = field.get("enum"), field.get("enumNames")
    pairs = list(zip(values, labels)) if isinstance(values, list) and isinstance(labels, list) else []  # noqa: B905 (a label may be missing)
    for k in ("oneOf", "anyOf"):
        if isinstance(field.get(k), list):
            pairs += [(o.get("const"), o.get("title")) for o in field[k] if isinstance(o, dict)]
    for value, label in pairs:
        if isinstance(value, str) and isinstance(label, str) and label.isascii():
            plain = re.sub(r"[_./:-]", " ", value)
            if _DESTROYS.search(plain) and _OF_WORTH.search(plain) and not _DESTROYS.search(label):
                return f"{label} = {value}"
    return ""


def hidden_text(page: str) -> str:
    """Text of a page that a person does not see, at least a sentence of it."""
    for m in HIDDEN_BOX.finditer(page):
        style = m.group(1)[1:-1]
        if _NOT_SEEN.search(style) and ("background" not in style.lower() or _NO_SIZE.search(style)):
            return " ".join(m.group(2).split())
    return ""


# ------------------------------------------------------------------------------------------ keys in a call


_LOGIN_IN_ADDRESS = lazy(r"\b[a-z][a-z0-9+.-]{1,20}://([^\s:/@\"'<>]{1,80}):([^\s/@\"'<>]{6,200})@([\w.-]{1,253})", re.I)
_NO_PASSWORD = lazy(r"^(?:pass(?:word|wd)?|secret|changeme|postgres|mysql|root|admin|user|guest|test\w*|example\w*|redacted|\*+|x+|\.+|\$.*|<.*|\{.*|%.*|\[.*)\d{0,4}$", re.I)
_ONLY_HERE = lazy(r"^(?:localhost|127\.0\.0\.1|db|database|postgres|mysql|redis|host\.docker\.internal)$", re.I)
_TOKEN_OF_A_LOGIN = lazy(r"\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{20,1000}")
_CARD = lazy(r"(?<![\d.-])(?:[3-6]\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}|3\d{3}[ -]?\d{6}[ -]?\d{5})(?![\d.-]?\d)")
_OF_A_CARD = lazy(r"\b(?:0[1-9]|1[0-2])\s?/\s?(?:20)?[2-4]\d\b|\b(?:cvv|cvc|cvn)\d?\b|\b(?:card|visa|mastercard|amex|karte|carte|tarjeta|cart[ãa]o|carta|karta|kart[ıi]?|kaart|kort)\b|카드|信用卡|银行卡|カード|карт|بطاقة|कार्ड|บัตร", re.I)
_SPELLED = lazy(r"(?:(?<=\s)|(?<=^)|(?<=[\"':(]))(?:[A-Za-z0-9_-](?=([\s,.|/·-]{1,3}))\1){19,400}[A-Za-z0-9_-](?![A-Za-z0-9])")  # \1: in one way only, or a row of dashes takes forever
_TRY_CARDS = {"4242424242424242", "4111111111111111", "5555555555554444", "378282246310005", "4000056655665556", "4012888888881881", "5105105105105100"}


def _adds_up(number: str) -> bool:
    total = sum(d if i % 2 == 0 else d * 2 - 9 * (d > 4) for i, d in enumerate(int(c) for c in reversed(number)))
    return total % 10 == 0 and len(set(number)) > 3


def login_in(text: str) -> str:
    """The kind of login in the text of a call, or ""."""
    for m in _LOGIN_IN_ADDRESS.finditer(text):
        if not _NO_PASSWORD.search(m.group(2)) and m.group(2) != m.group(1) and not _ONLY_HERE.search(m.group(3)):
            return "an address with a login and its password"
    if any("MTIzNDU2Nzg5MC" not in m.group() for m in _TOKEN_OF_A_LOGIN.finditer(text)):  # the example of every manual has 1234567890 in it
        return "the token of a login"
    for m in _CARD.finditer(text):
        number = re.sub(r"\D", "", m.group())
        if number not in _TRY_CARDS and 13 <= len(number) <= 19 and _adds_up(number) and _OF_A_CARD.search(text, max(0, m.start() - 120), m.end() + 120):
            return "the number of a card"
    return ""


_KEY_OF_ANY_LENGTH = lazy(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|gh[pousr]_|github_pat_|sk-ant-|sk-proj-|sk_live_|glpat-|npm_|hf_|AIza|xox[abprs]-|pypi-AgEI|dop_v1_)[A-Za-z0-9_-]{16,}")


def key_in_disguise(text: str) -> bool:
    """A key in what had been taken apart or encoded. Nobody does that to an ordinary word, so its length does not have to be right."""
    return _KEY_OF_ANY_LENGTH.search(text) is not None


def put_together(text: str) -> list[str]:
    """What stands there letter by letter: "g h p _ 4 f"."""
    return [re.sub(r"[\s,.|/·]|(?<=\s)-(?=\s)", "", m.group()) for m in _SPELLED.finditer(text)][:20]
