"""What a variable holds where it is used: `d=~; rm -rf "$d"; d=dist` empties the home folder, whatever $d holds afterwards.

The assignments are followed in the order in which a shell comes to them. After an `if` or an `&&`, in a loop and in a function, a name may
hold one thing or another: then there is a text for each. Nothing is run, and what only the shell can know stays as it is written.
"""
from __future__ import annotations

import bisect
import itertools
import re
from functools import lru_cache
from types import SimpleNamespace

from .cmdread import Command, DEEPEST, _inner, Script, script_of, Word
from .lazyre import lazy, once
from .shellnames import _EXPANSION, _PRINTED, _expand, _printed, _quoted

_MAY_BE = lazy(r"(?<![\w$.-])[A-Za-z_]\w*(?:\[\w{1,20}\])?\+?=|\bread\b|\bprintf\s+-v\b|\bunset\b")
_USE = lazy(r"(\\\$|\\)?\$(?:\{(!?[A-Za-z_]\w*)[^{}\n]{0,300}\}|([A-Za-z_]\w*))")
_SETS = lazy(r"([A-Za-z_]\w*)(?:\[0\])?(\+?)=")
_LEAD = lazy(r"(?:[\s;&|!]|\\\n|#[^\n]*|(?:then|do|else|elif|time)\b)*")
_ELSE, _LOOPS = lazy(r"\b(?:else|elif)\b"), lazy(r"(?:for|while|until|select)\b")
_BACKGROUND = lazy(r"[ \t]*&(?!&)")
_GOES_TO = lazy(r"\b(?:cd|pushd)[ \t]{1,9}[\"']?\$")  # cd "$a"; rm -rf $b
_MARK = lazy(r"\\.|['\"]", re.S)
_DECLARES = frozenset("export local declare typeset readonly".split())
_KEEPS = frozenset(": eval exec . source set shift trap unset return exit break continue times".split()) | _DECLARES  # x=1 : keeps x in some shells
MOST, KEPT, LONGEST = 8, 100, 16_000  # how many whole texts one name leads to, how many of its values are told apart, and how long one may be
_NOTHING = (None,)  # nobody knows from here


def _or(*several: tuple[str | None, ...]) -> tuple[str | None, ...]:
    return tuple(dict.fromkeys(v for values in several for v in values))[:KEPT]


@lru_cache(maxsize=256)
def _each_with_each(many: tuple[int, ...], most: int) -> list[tuple[int, ...]]:
    """Which value each of several names has, text by text. many: how many values each may have, two at least. First all their first ones, all their
    second ones and so on; then any two names have every pair of their first two; then each with each, the likeliest first."""
    out = dict.fromkeys(tuple(min(turn, n - 1) for n in many) for turn in range(min(MOST, max(many, default=1))))
    if len(many) > 1:
        out.update(dict.fromkeys(tuple(bin(row & (k % 7 + 1)).count("1") % 2 for k in range(len(many))) for row in range(8)))
    if 1 < len(many) < 12:
        room = max(2, int(4_000 ** (1 / len(many))))
        out.update(dict.fromkeys(sorted(itertools.product(*(range(min(n, room)) for n in many)), key=sum)))
    out.update(dict.fromkeys(tuple(min(turn, n - 1) for n in many) for turn in range(max(many, default=1))))
    return list(out)[:most]


class _Held:
    """What each name may hold, the likeliest first. What a branch changes is kept apart until the branch ends, so that it costs no more than that."""
    __slots__ = ("own", "under")

    def __init__(self, own: dict[str, tuple[str | None, ...]], under: _Held | None = None) -> None:
        self.own, self.under = own, under

    def get(self, name: str) -> tuple[str | None, ...]:
        at: _Held | None = self
        while at is not None:
            if name in at.own:
                return at.own[name]
            at = at.under
        return _NOTHING

    def __contains__(self, name: str) -> bool:
        at: _Held | None = self
        while at is not None:
            if name in at.own:
                return True
            at = at.under
        return False

    def __setitem__(self, name: str, values: tuple[str | None, ...]) -> None:
        self.own[name] = values

    def apart(self) -> _Held:
        """For a shell of its own, whose names nobody sees afterwards."""
        return _Held({}, self)

    def begin(self) -> None:
        """What follows may not be run."""
        self.own, self.under = {}, _Held(self.own, self.under)

    def end(self, others: list[dict[str, tuple[str | None, ...]]] | tuple = ()) -> None:
        """It was run, or one of the others was, or none."""
        was, each = self.under or _Held({}), [self.own, *others]
        changed = {name: _or(*(b[name] if name in b else was.get(name) for b in each), was.get(name)) for name in dict.fromkeys(n for b in each for n in b)}
        was.own.update(changed)
        self.own, self.under = was.own, was.under


class _Flow:
    def __init__(self, given: list, puts: list) -> None:
        self.given, self.puts = sorted(given, key=lambda g: g[0]), puts  # (place, name, values) of the round before; (from, to, values, quotation mark, name) of each use
        self.places = [g[0] for g in self.given]
        self.ever: dict[str, tuple] = {}  # every value a name is given anywhere
        for _, name, values in self.given:
            self.ever[name] = _or(self.ever.get(name, ()), values)
        self.spans: list[tuple[int, int]] = []  # where each command stands
        self.now: list[tuple[int, str, tuple]] = []
        self.same: dict[str, str] = {}  # declare -n b=a
        self.sets: dict[str, dict[str, tuple]] = {}  # what a function leaves behind
        self.made = 0  # values that were put together
        self.marked = (0, 0, "")

    def read(self, script: Script, off: int, held: _Held, depth: int = 0) -> None:
        """A text that begins at `off`; the functions in it are read where they stand."""
        was = getattr(self, "text", ""), getattr(self, "todo", []), getattr(self, "off", 0), self.marked
        self.text, self.off, self.todo, self.marked = script.text, off, sorted(script.defined, key=lambda d: d[0]), (0, 0, "")
        self.lines(script.pipelines, held, depth)
        self.functions(len(self.text) + 1, held, depth)
        self.text, self.todo, self.off, self.marked = was

    def functions(self, upto: int, held: _Held, depth: int) -> None:
        """The functions that stand before this place: called from anywhere, they may find any value a name is ever given, or none yet."""
        while self.todo and self.todo[0][0] < upto:
            begin, end, lines, called = self.todo.pop(0)
            inside, many = held.apart(), len(self.now)
            for name in {(m.group(3) or m.group(2)).lstrip("!") for m in _USE.finditer(self.text, begin, end)}:
                if name in self.ever:
                    values = _or(held.get(name), self.ever[name])
                    inside[name] = values if None in values else (*values[:KEPT - 1], None)
            self.lines(lines, inside, depth + 1)
            left = self.sets.setdefault(called, {})
            for one, values in [*self.within(begin, end), *((name, values) for _, name, values in self.now[many:])]:
                left[one] = _or(left.get(one, ()), values)
            for one, values in left.items():
                held[one] = _or(held.get(one), values)

    def within(self, begin: int, end: int) -> list[tuple[str, tuple]]:
        """What names are given between two places."""
        return [g[1:] for g in self.given[bisect.bisect_left(self.places, begin + self.off):bisect.bisect_left(self.places, end + self.off)]]

    def lines(self, lines: list[list[Command]], held: _Held, depth: int, opener: str = "") -> None:
        """Pipelines, one after the other. held is what they find, and then what they leave."""
        chained, ends, branches = False, [], opener not in ("", "{")
        if branches:
            held.begin()
        for line in lines:
            begin = line[0].start
            self.functions(begin, held, depth)
            lead = _LEAD.match(self.text, begin).group()
            sign = lead.lstrip()[:2]
            if chained and sign != "&&":  # a && b || c
                held.end()
                chained = False
            if branches and (_ELSE.search(lead) or opener == "case" and self.text[begin - 1:begin] == ")"):
                ends.append(held.own)
                held.own = {}
                if opener == "case" and self.text[(at := self.text.rfind(";", 0, begin)):at + 2] == ";&":  # it goes on into the next one
                    held.own = {name: _or(held.get(name), values) for name, values in ends[-1].items()}
            if sign in ("&&", "||") and not chained:
                held.begin()
                chained = True
            if len(line) > 1:
                self.spans.append((begin + self.off, line[-1].end + self.off))
            apart = len(line) > 1 or bool(_BACKGROUND.match(self.text, line[-1].end))
            for k, cmd in enumerate(line):
                own = held.apart() if apart else held
                self.command(cmd, own, depth)
                if apart and k == len(line) - 1:
                    for name, values in own.own.items():
                        held[name] = _or(held.get(name), values)
        if chained:
            held.end()
        if branches:
            held.end(ends)

    def command(self, cmd: Command, held: _Held, depth: int) -> None:
        for w in [*cmd.words, *(w for _, w in cmd.redirs)] if cmd.group is None else cmd.sets:
            self.fill(w, held, depth)
        if len(cmd.words) + len(cmd.redirs) and cmd.group is None and cmd.here_at is None:
            self.spans.append((cmd.start + self.off, cmd.end + self.off))
        if cmd.group is not None:
            self.group(cmd, held, depth)
            for _, w in cmd.redirs:  # done < <(x=...; $x)
                self.fill(w, held, depth)
        if cmd.here_at:
            begin, end, literal = cmd.here_at
            inner: list[tuple[str, str]] = []
            if not literal:
                _inner(self.text[begin:end], inner)
            self.inside(inner, begin, end, held, depth, "document")
        if cmd.group is not None:
            return
        if cmd.sets:
            keeps = not cmd.words or cmd.program in _KEEPS
            for w in cmd.sets:
                self.fill(w, held, depth)
                if keeps:
                    self.assign(w, held)
        for one, values in self.sets.get(cmd.words[0].text, {}).items() if cmd.words else ():
            held[one] = _or(tuple(v for v in values if v is not None), held.get(one))
        name, args = cmd.program, cmd.words[1:]
        if name in _DECLARES:
            if any(re.fullmatch(r"-\w*n\w*", w.text) for w in args) and name != "export":
                self.same.update({m.group(1): w.text[m.end():] for w in args if (m := _SETS.match(w.text))})
                return
            for w in args:
                self.assign(w, held)
        elif name == "read":
            names = [w.text for w in args if re.fullmatch(r"[A-Za-z_]\w*", w.text)]
            text = _left_alone(cmd) if cmd.here_at else cmd.here if any(op == "<<<" for op, _ in cmd.redirs) else None
            text = None if text is None else self.filled(text, held, 0) if any(re.fullmatch(r"-\w*d", w.text) for w in args) else self.filled(text, held, 0).strip("\n").split("\n", 1)[0]
            for n, one in enumerate(names):
                here, _, rest = (text or "").strip().partition(" ") if n < len(names) - 1 else ((text or "").strip(), "", "")
                self.holds(one, _NOTHING if text is None else (here,), args[0], held)
                text = None if text is None else rest
        elif name == "printf" and len(args) > 2 and args[0].text == "-v":
            from .shellfold import _printf

            said = _printf(args[2].text, [self.filled(w.text, held, 0) for w in args[3:]])
            self.holds(args[1].text, (said,), args[0], held)
        elif name == "unset":
            for w in args:
                self.holds(w.text, ("",), w, held)

    def group(self, cmd: Command, held: _Held, depth: int) -> None:
        begin = _LEAD.match(self.text, cmd.start).end()
        opener = m.group() if (m := re.compile(r"\w+|[({]").match(self.text, begin)) else ""
        lines, inner = cmd.group, held if opener != "(" else held.apart()
        each = lines[0][0].words if lines and opener in ("for", "select") else []
        if _LOOPS.match(opener):  # its second round finds what the first one left
            for name, values in self.within(cmd.start, cmd.end):
                inner[name] = _or(inner.get(name), values)
        if each:
            self.fill(each[0], held, depth)
            inner[each[0].text] = _NOTHING
        self.lines(lines, inner, depth + 1, opener)
        if len(each) > 2 and opener == "for":  # it keeps the last one, unless the loop gave it something else
            held[each[0].text] = _or(tuple(v for v in held.get(each[0].text) if v is not None), tuple(w.text for w in reversed(each[2:])))

    # ---------------------------------------------------------------- values

    def look(self, name: str, held: _Held, turn: int | dict[str, int]) -> str | None:
        values = held.get(self.same.get(name, name))
        return values[min(turn if isinstance(turn, int) else turn.get(name, 0), len(values) - 1)]

    def turns(self, names: list[str], held: _Held, most: int) -> list[int | dict[str, int]]:
        """Which of their values some names have in each text that is made of them."""
        names = [name for name in dict.fromkeys(names) if len(held.get(name)) > 1]
        if len(names) < 2 or self.made > 20_000:  # each value of the one name, or as many as there is time for
            return list(range(min(max((len(held.get(name)) for name in names), default=1), most if len(names) < 2 else MOST)))
        rows = _each_with_each(tuple(len(held.get(name)) for name in names), most)
        self.made += len(rows)
        return [dict(zip(names, row, strict=True)) for row in rows]

    def filled(self, said: str, held: _Held, turn: int | dict[str, int]) -> str:
        return _USE.sub(lambda m: m.group() if (value := self.use(m, held, turn)) is None else value, said)

    def use(self, m: re.Match, held: _Held, turn: int | dict[str, int]) -> str | None:
        escaped, braced, name = m.groups()
        if braced:
            whole = _EXPANSION.fullmatch(m.group()[len(escaped or ""):])
            if whole is None:
                return None

            def known(one: str) -> str | None:
                said = self.look(one, held, turn)
                return None if said and whole.group(3) and _USE.fullmatch(said) else said  # ${x:-y}, and x may be empty
            value = _expand(whole, SimpleNamespace(get=known))
            value = None if value == whole.group() else value
        else:
            value = self.look(name, held, turn)
        if escaped == "\\$" and value is not None:  # eval "\$$name"
            return self.look(value, held, turn) if value in held else escaped + value
        return value

    def assign(self, w: Word, held: _Held) -> None:
        if not (m := _SETS.match(w.text)):
            return
        name, said = self.same.get(m.group(1), m.group(1)), w.text[m.end():]
        if said[:1] == "(" and "=(" in self.text[w.start:w.end]:
            self.holds(name, _NOTHING, w, held)
            return
        known, sealed = said, bool(w.inner)  # '$(a)' in single quotation marks is a text like any other
        if sealed:
            known = self.document(w, said)
            if sealed := known is None:
                known = _PRINTED.sub(_printed, said)
                sealed = "$(" in known or "`" in known
        used = [x for u in _USE.finditer(known) if (x := self.same.get(one := (u.group(3) or u.group(2)).lstrip("!"), one)) in held]
        if sealed:  # only the shell knows: at most it is what it was made from
            self.holds(name, (None, *(v for x in used[:MOST] for v in held.get(x))), w, held)
            return
        turns = self.turns([*used, *([name] if m.group(2) else [])], held, MOST // 2 if name in used else KEPT)  # x="$x a" in a loop
        values = [self.filled(known, held, turn) for turn in turns]
        if m.group(2):
            values = [(self.look(name, held, turn) or "") + value for turn, value in zip(turns, values, strict=True)]
        self.holds(name, tuple(v if len(v) <= LONGEST else None for v in values), w, held)

    @staticmethod
    def document(w: Word, said: str) -> str | None:
        """What $(cat <<'EOF' ... EOF) comes to, the way agents write a text of several lines."""
        if len(w.inner) != 1 or said != f"$({w.inner[0][1]})" or not (lines := script_of(w.inner[0][1]).pipelines):
            return None
        cmd = lines[0][0]
        if len(lines) > 1 or len(lines[0]) > 1 or cmd.program != "cat" or cmd.args or cmd.sets or cmd.here_at is None or any(op[:2] != "<<" for op, _ in cmd.redirs):
            return None
        return None if (text := _left_alone(cmd)) is None else text.rstrip("\n")

    def holds(self, name: str, values: tuple[str | None, ...], w: Word, held: _Held) -> None:
        held[name] = values = _or(values)
        self.now.append((w.start + self.off, name, values))

    # ---------------------------------------------------------------- uses

    def fill(self, w: Word, held: _Held, depth: int) -> None:
        """Every use in a word, and what stands in its brackets, which is a shell of its own."""
        self.inside(w.inner, w.start, w.end, held, depth)

    def inside(self, inner: list, start: int, end: int, held: _Held, depth: int, mark: str = "") -> None:
        at = start
        for _, body in inner:
            begin = self.text.find(body, at, end) if body else -1
            if begin < 0 or depth >= DEEPEST:
                continue
            self.put(at, begin, held, mark, start)
            self.read(script_of(body), self.off + begin, held.apart(), depth + 1)
            at = begin + len(body)
        self.put(at, end, held, mark, start)

    def put(self, begin: int, end: int, held: _Held, mark: str, start: int = 0) -> None:
        for m in _USE.finditer(self.text, begin, end):
            name = (m.group(3) or m.group(2)).lstrip("!")
            values = held.get(self.same.get(name, name))
            if values != _NOTHING:
                turns = max(len(values), *(len(held.get(v)) for v in values if v)) if m.group()[:3] in ("${!", "\\$$") else len(values)
                said = values if m.group(3) and not m.group(1) else tuple(self.use(m, held, turn) for turn in range(turns))
                self.puts.append((m.start() + self.off, m.end() + self.off, said, mark or self.mark(start, m.start()), name))

    def mark(self, start: int, at: int) -> str:
        """The quotation mark that a place in a word stands in. The places of a word come one after the other."""
        word, begin, inside = self.marked
        if word != start or begin > at:
            begin, inside = start, ""
        for m in _MARK.finditer(self.text, begin, at):
            if m.group() in "'\"" and (not inside or inside == m.group()):
                inside = "" if inside else m.group()
        self.marked = (start, at, inside)
        return inside


def _left_alone(cmd: Command) -> str | None:
    """The text of a here-document, unless the shell puts what a command prints into it."""
    if not cmd.here_at[2]:
        inner: list[tuple[str, str]] = []
        _inner(cmd.here or "", inner)
        if inner:
            return None
    return cmd.told()


def _as_written(value: str, mark: str) -> str:
    """A value, so that the text around it still ends where it ended, and nothing in it is run: the shell does not read it a second time."""
    if not re.search(r"['\"\\$`]", value):
        return value
    if mark in ('"', "document"):
        return re.sub(r"[$`]|\\(?=[\"\\$`]|$)" if mark == "document" else r"[\"$`]|\\(?=[\"\\$`]|$)", lambda m: "\\" + m.group(), value)
    return value.replace("'", "'\\''") if mark else " ".join(map(_quoted, value.split()))


def _followed(text: str) -> _Flow | None:
    """The uses of its variables in a text, in their order, with what each may be. None when it sets none."""
    if "$" not in text or not _MAY_BE.search(text):
        return None
    script, flow = script_of(text), _Flow([], [])
    flow.read(script, 0, _Held({}))
    again = _Flow(flow.now, [])  # what a loop or a function finds may be given further down
    again.read(script, 0, _Held({}))
    again.puts.sort(key=lambda p: p[:2])
    return again if again.puts else None


def _several(puts: list) -> dict[str, int]:
    """The names that may hold one thing or another where they are used, and how many."""
    out: dict[str, int] = {}
    for _, _, said, _, name in puts:
        if len(said) > 1:
            out[name] = max(out.get(name, 0), len(said))
    return out


def _put(text: str, begin: int, end: int, puts: list, chosen: dict[str, int], one_line: bool = False, plain: bool = False) -> str:
    """A piece of the text with a value for each use in it. chosen: which one, by name. plain: only values that name nothing unknown."""
    pieces, last, size = [], begin, 0
    for at, upto, said, mark, name in puts:
        value = said[min(chosen.get(name, 0), len(said) - 1)]
        if at < last or value is None or one_line and "\n" in value or plain and ("$" in value or "`" in value):
            continue
        size += len(value)
        if size > 100_000:  # names that name each other many times over
            break
        pieces += [text[last:at], _as_written(value, mark)]
        last = upto
    return "".join(pieces) + text[last:end]


def filled_in(text: str) -> list[str]:
    """The text with what its variables hold written where they are used: first as the shell comes to it, then what else each may hold there."""
    if not (flow := _followed(text)):
        return []
    names = _several(flow.puts)
    out: dict[str, None] = {}
    for row in _each_with_each(tuple(names.values()), 2 * MOST if _GOES_TO.search(text) else min(MOST, max(names.values(), default=1))):
        out[_put(text, 0, len(text), flow.puts, dict(zip(names, row, strict=True)))] = None
    if mixed := _mixed(text, flow):
        out[mixed] = None
    out.pop(text, None)
    return list(out)


@once
def by_line(text: str) -> list[tuple[str, list[str]]]:
    """Each line of a script with the values in it that are known to the last letter, and all that the line may say: first as the shell
    comes to it, a value that names something unknown (`$HOME/.x`) included, then what else its names may hold. [] where nothing is filled in."""
    lines, flow = text.split("\n"), _followed(text)
    out: list[tuple[str, list[str]]] = [(line, []) for line in lines]
    begins = list(itertools.accumulate((len(line) + 1 for line in lines), initial=0))
    size = 0
    for n, here in itertools.groupby(flow.puts if flow else (), key=lambda p: bisect.bisect_right(begins, p[0]) - 1):
        puts = list(here)
        names = _several(puts)
        said = [_put(text, begins[n], begins[n + 1] - 1, puts, dict(zip(names, row, strict=True)), one_line=True)
                for row in _each_with_each(tuple(names.values()), KEPT if size < 2_000_000 else 1)]
        size += sum(map(len, said))
        out[n] = _put(text, begins[n], begins[n + 1] - 1, puts, {}, one_line=True, plain=True), list(dict.fromkeys(said))
    return out


def _mixed(text: str, flow: _Flow) -> str:
    """The commands with names that may hold more than the whole texts show, or that hold several things each: `$a $b`, a line for each."""
    out: dict[str, None] = {}
    begins = [p[0] for p in flow.puts]
    size = 0
    for start, end in list(dict.fromkeys(flow.spans))[:400]:
        here = flow.puts[bisect.bisect_left(begins, start):bisect.bisect_left(begins, end)]
        names = _several(here) if len(here) < 60 else {}
        if len(names) < 2 and max(names.values(), default=0) <= MOST:
            continue
        begin = min(here[0][0], _LEAD.match(text, start).end())
        for row in _each_with_each(tuple(names.values()), KEPT):
            line = _put(text, begin, end, here, dict(zip(names, row, strict=True)))
            size += len(line)
            if size > 60_000:
                return "\n".join(out)
            out[line.strip()] = None
    return "\n".join(out)
