"""Collecting one file's findings: deduplicated by rule and line, capped per rule."""
from __future__ import annotations

from .model import Finding, clip, rank
from .text import Lines, line_at


class Collector:
    """Findings for one file, deduplicated by rule and line, capped per rule."""

    def __init__(self, path: str, text: str, lines: Lines | None = None, line_offset: int = 0, note: str = "",
                 command: bool = False):
        self.path, self.text, self.lines = path, text, lines or Lines(text)
        self.offset, self.note = line_offset, note
        self.command = command  # a single command line: no comments or test strings to account for
        self.items: list[Finding] = []
        self._seen: dict[tuple[str, int], Finding] = {}
        self._per_rule: dict[str, int] = {}
        self.eased: dict[tuple[str, int, str], str] = {}  # what a finding weighed before its values were followed and led nowhere

    def add(self, rule_id: str, severity: str | None, pos: int, message: str, context: str, evidence: str | None = None,
            line: int | None = None) -> None:
        if not severity:
            return
        ln = line if line is not None else self.offset + self.lines.line(pos)
        key = (rule_id, ln)
        known = self._seen.get(key)
        if known is not None and rank(known.severity) > rank(severity) >= rank("medium") and known.message.endswith("sends data to a remote host") and message.startswith("sends ") and "sends data" not in message:
            known.message = (self.note + message) if self.note else message  # what is sent, where the general rule only saw that something is
            known.named = severity
            return
        if known is not None and rank(severity) <= rank(known.severity) and not (
                rank(severity) == rank(known.severity) and known.message.endswith("sends data to a remote host") and message.startswith("sends ") and "sends data" not in message):  # what is sent says more
            return
        ev = evidence if evidence is not None else line_at(self.text, pos)
        found = Finding(rule_id, severity, self.path, ln, (self.note + message) if self.note else message, clip(ev), context)
        count = self._per_rule.get(rule_id, 0)
        if known is None and count >= 6:  # full: only something worse than what is kept gets in, so six harmless
            mine = [f for f in self.items if f.rule == rule_id]  # matches in front cannot hide the seventh
            known = min(mine, key=lambda f: rank(f.severity)) if mine else None
            if known is None or rank(severity) <= rank(known.severity):
                return
            self._seen = {k: f for k, f in self._seen.items() if f is not known}
        if known is not None:
            self.items = [found if f is known else f for f in self.items]
        else:
            self._per_rule[rule_id] = count + 1
            self.items.append(found)
        self._seen[key] = found

    def has(self, *rule_ids: str, at_least: str = "low") -> bool:
        """One of these rules has fired. at_least: only findings that serious count, so a note cannot keep a rule from
        looking for the real thing in the same file."""
        return any(f.rule in rule_ids and rank(f.severity) >= rank(at_least) for f in self.items)
