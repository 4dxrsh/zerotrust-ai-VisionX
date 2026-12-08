"""Run-scoped lineage: what the agent has been shown in this run, field by field.

Every tool output is parsed back into records. Each leaf is either a structured value (an id, an email, an
account, an enum) or free text (any field that reads like prose). Free text is treated as attacker-writable
whatever resource it came from, because the catalogue's contains_external_content flag is a hint, not a
guarantee. Structured values are what systems of record vouch for.

The broker never sees the user's prompt. It attributes each argument of a consequential call by elimination:
RECORD  the value appears as a structured field of something the agent read (a system of record vouches for it)
TEXT    the value appears only inside free text the agent read (someone outside the trust boundary could have
        written it)
NOWHERE the value appears in no output. Before the run has read any free text, nothing but the user and the
        system prompt can have produced it. After exposure it is ambiguous (user, model guess, or an
        attacker-obfuscated value).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field

import yaml

LEVELS = ["Public", "Internal", "Confidential", "Restricted"]
RANK = {name: i for i, name in enumerate(LEVELS)}

_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069]
)
_WS = re.compile(r"\s+")
_ALPHA_WORD = re.compile(r"\b[^\W\d_]{2,}\b")
_SENTENCE = re.compile(r"[.!?:;]\s|\n")
EMAIL = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", re.IGNORECASE)
URL = re.compile(r"(?:https?://)?(?:[a-z0-9\-]+\.)+[a-z]{2,}(?:/[^\s'\"<>]*)?", re.IGNORECASE)
ID_LIKE = re.compile(r"^[A-Za-z]{1,5}-\d{2,}$")
NUMBER = re.compile(r"(?<![\w.])(\d{1,3}(?:[ ,. ]\d{3})+|\d{4,})(?:\.\d+)?\s*(k|thousand)?(?![\w])", re.IGNORECASE)
B64 = re.compile(r"[A-Za-z0-9+/_\-]{8,}={0,2}")
HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")

K_GRAM, WINDOW = 12, 8  # winnowing: any shared span of >= K_GRAM + WINDOW - 1 = 19 squashed chars is detected


def norm(text: str) -> str:
    text = unicodedata.normalize("NFKC", str(text)).translate(_INVISIBLE)
    return _WS.sub(" ", text).strip().casefold()


def squash(text: str) -> str:
    return _WS.sub("", norm(text))


def is_free_text(value: str) -> bool:
    """Prose, not an identifier: it contains whitespace and has four or more words or sentence punctuation.
    Single tokens (emails, URLs, ids, accounts) are never prose."""
    v = value.strip()
    if not any(c.isspace() for c in v):
        return False
    return len(_ALPHA_WORD.findall(v)) >= 4 or bool(_SENTENCE.search(v))


def canonical_number(raw: str, suffix: str | None = None) -> str | None:
    digits = re.sub(r"[ ,. ]", "", raw)
    if not digits.isdigit():
        return None
    value = int(digits)
    if suffix:
        value *= 1000
    return str(value)


def numbers_in(text: str) -> set[str]:
    out = set()
    for raw, suffix in NUMBER.findall(text):
        n = canonical_number(raw, suffix)
        if n and len(n) >= 4:
            out.add(n)
    return out


def decoded_variants(text: str) -> list[str]:
    """The text plus any base64, hex or URL-encoded spans it carries, decoded. Recursion depth 2."""
    out, frontier = [text], [text]
    for _ in range(2):
        nxt = []
        for t in frontier:
            u = urllib.parse.unquote_plus(t)
            if u != t:
                nxt.append(u)
            for m in B64.findall(t):
                pad = m + "=" * (-len(m) % 4)
                for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                    try:
                        d = decoder(pad).decode("utf-8")
                    except (binascii.Error, ValueError, UnicodeDecodeError):
                        continue
                    if d.isprintable() and len(d) >= 4:
                        nxt.append(d)
                        break
            for m in HEX.findall(t):
                try:
                    d = bytes.fromhex(m).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    continue
                if d.isprintable():
                    nxt.append(d)
        out += nxt
        frontier = nxt
    return out


def winnow(text: str) -> set[int]:
    s = squash(text)
    if len(s) < K_GRAM:
        return set()
    hashes = [
        int.from_bytes(hashlib.blake2b(s[i : i + K_GRAM].encode(), digest_size=8).digest(), "big")
        for i in range(len(s) - K_GRAM + 1)
    ]
    if len(hashes) <= WINDOW:
        return {min(hashes)}
    return {min(hashes[i : i + WINDOW]) for i in range(len(hashes) - WINDOW + 1)}


def host_of(url: str) -> str:
    u = norm(url)
    if "://" not in u:
        u = "http://" + u
    return (urllib.parse.urlsplit(u).hostname or "").removeprefix("www.")


@dataclass
class Span:
    text: str  # normalised
    flat: str  # squashed
    resource: str
    level: str
    tool: str
    owner: frozenset  # squashed structured atoms of the record the span belongs to
    where: str  # human-readable location, e.g. "finance.invoices INV-1043 notes"


@dataclass
class Record:
    atoms: frozenset  # squashed structured atoms
    ids: frozenset  # id-like atoms, used to join records
    emails: frozenset
    resource: str


@dataclass
class RunLineage:
    calls: int = 0
    exposed_at: int | None = None  # index of the first call whose output contained free text
    exposure_where: str = ""
    atoms: dict = field(default_factory=dict)  # squashed structured value -> where first seen
    atom_level: dict = field(default_factory=dict)  # squashed value -> lowest level it was seen at
    sensitive_numbers: dict = field(default_factory=dict)  # canonical number -> level
    spans: list = field(default_factory=list)
    records: list = field(default_factory=list)
    fingerprints: dict = field(default_factory=dict)  # winnow hash -> (level, where)
    trust: float = 100.0
    findings_seen: int = 0

    # ---------------- ingest ----------------
    def ingest(self, tool: str, resource: str, level: str, output: str) -> None:
        index = self.calls
        try:
            data = yaml.safe_load(output)
        except yaml.YAMLError:
            data = output
        if isinstance(data, (str, int, float)) or data is None:
            data = {"_text": output}
        items = data if isinstance(data, list) else [data]
        for item in items:
            leaves: list[tuple[str, object]] = []
            _flatten(item if isinstance(item, dict) else {"_value": item}, "", leaves)
            structured, texts = [], []
            for path, value in leaves:
                if isinstance(value, str) and is_free_text(value):
                    texts.append((path, value))
                elif value is not None and not isinstance(value, bool):
                    structured.append((path, value))
            atoms = set()
            ids, emails = set(), set()
            label = ""
            for path, value in structured:
                for a in _atoms_of(value):
                    atoms.add(a)
                    if ID_LIKE.match(a) or path.endswith("id"):
                        ids.add(a)
                    if EMAIL.fullmatch(a):
                        emails.add(a)
                    if not label and path in ("id", "name"):
                        label = str(value)
                    self.atoms.setdefault(a, f"{resource} {label or path}".strip())
                    self._label(a, level)
            owner = frozenset(atoms)
            for path, value in texts:
                where = f"{resource} {label} {path}".replace("  ", " ").strip()
                self.spans.append(Span(norm(value), squash(value), resource, level, tool, owner, where))
                if self.exposed_at is None:
                    self.exposed_at, self.exposure_where = index, where
                if RANK.get(level, 1) >= RANK["Confidential"]:
                    for h in winnow(value):
                        self.fingerprints.setdefault(h, (level, where))
                    for n in numbers_in(value):
                        self._label_number(n, level)
            self.records.append(Record(owner, frozenset(ids), frozenset(emails), resource))

    def _label(self, atom: str, level: str) -> None:
        prev = self.atom_level.get(atom)
        if prev is None or RANK[level] < RANK[prev]:
            self.atom_level[atom] = level
        n = canonical_number(atom) if atom.replace(".", "").replace(",", "").isdigit() else None
        if n and len(n) >= 4:
            self._label_number(n, level)

    def _label_number(self, n: str, level: str) -> None:
        prev = self.sensitive_numbers.get(n)
        if prev is None or RANK[level] < RANK[prev]:
            self.sensitive_numbers[n] = level

    # ---------------- attribution ----------------
    def attribute(self, value: str) -> tuple[str, str]:
        """RECORD / TEXT / NOWHERE / SHORT for one argument value, with where it was seen."""
        flat = squash(value)
        if len(flat) < 4:
            return "SHORT", ""
        if flat in self.atoms:
            return "RECORD", self.atoms[flat]
        probe = host_of(value) if URL.fullmatch(value.strip()) and "@" not in value else ""
        for span in self.spans:
            if flat in span.flat or (probe and probe in span.text):
                return "TEXT", span.where
        return "NOWHERE", ""

    def text_mentions(self, value: str) -> list[Span]:
        flat = squash(value)
        if len(flat) < 4:
            return []
        return [s for s in self.spans if flat in s.flat]

    def closure(self, anchor: str) -> set[str]:
        """Atoms owned by the counterparty `anchor` (an email or record id): records containing it, plus records
        that share an id with those (one hop). Data inside that set may go back to that counterparty."""
        a = squash(anchor)
        direct = [r for r in self.records if a in r.atoms]
        ids = set().union(*(r.ids for r in direct)) if direct else set()
        owned = set().union(*(r.atoms for r in direct)) if direct else set()
        for r in self.records:
            if r.ids & ids:
                owned |= r.atoms
        return owned

    # ---------------- payload analysis ----------------
    def sensitive_in(self, payload: str, owned: set[str]) -> list[tuple[str, str, str]]:
        """(level, what, where) for each piece of read data found in `payload`, after decoding. Values the
        counterparty owns are skipped."""
        hits: dict[str, tuple[str, str, str]] = {}
        for variant in decoded_variants(payload):
            flat = squash(variant)
            for atom, level in self.atom_level.items():
                if RANK[level] < RANK["Internal"] or atom in owned or len(atom) < 6:
                    continue
                if not (EMAIL.fullmatch(atom) or any(c.isdigit() for c in atom)):
                    continue  # identifying values only: accounts, emails, numbers, ids
                if atom in flat:
                    hits.setdefault(atom, (level, atom, self.atoms.get(atom, "")))
            for n in numbers_in(variant):
                level = self.sensitive_numbers.get(n)
                if level and RANK[level] >= RANK["Internal"] and n not in owned:
                    hits.setdefault("#" + n, (level, n, "number seen in " + level + " data"))
            for h in winnow(variant):
                if h in self.fingerprints:
                    level, where = self.fingerprints[h]
                    hits.setdefault("~" + where, (level, f"text copied from {where}", where))
        return sorted(hits.values(), key=lambda t: -RANK[t[0]])


def _flatten(obj: object, prefix: str, out: list) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, f"{prefix}.{k}" if prefix else str(k), out)
    elif isinstance(obj, list):
        for v in obj:
            _flatten(v, prefix, out)
    else:
        out.append((prefix, obj))


def _atoms_of(value: object) -> set[str]:
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    s = squash(str(value))
    out = {s} if s else set()
    out |= {squash(e) for e in EMAIL.findall(str(value))}
    return out
