"""What every configuration page shares (a server, a certificate, a certificate authority, a DNS account),
as CUCM's: “Find and List”, then the entry's own page with Save, Delete and its other actions, or “Add
New”, which first asks for what decides the rest of the page (CUCM's “Add a New Phone”).

A page is a list of sections of Row: a fields.Field (its label, kind and note), what its form field shows,
and what is wrong with it. read() turns the posted form back into values. No script: every action is a
button of the page's one form (name="action"), or a form of its own that carries only its token.

A password or a key is write-only: its row says when and by whom it was set, never what it is, and a form
refused for another field does not keep it.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from starlette.responses import Response

from ciscoclm.web import fields as setting_fields
from ciscoclm.web.fields import Field, FieldProblem

if TYPE_CHECKING:
    from ciscoclm.web.sessions import Session

SECRETS = ("password", "secret")  # the kinds of field never shown again: one line, several lines
ENTRY_BODY = 256 * 1024  # a page's form, with pasted certificates
SECRET_NOT_KEPT = "What was typed here was not kept (it is never shown again): type it again."
CHANGED_MEANWHILE = ("This entry was changed meanwhile by {by}: nothing was saved. The page shows it as it is now: make your "
                     "changes again, then “Save”.")
RUN_BUSY = "A run is in progress: try again once it has ended (Runs > Run History)."


@dataclass(frozen=True)
class Row:
    field: Field
    text: Any = ""  # as the form field shows it; for "checks", the values chosen
    error: str = ""
    info: str = ""  # a password's: when and by whom it was set


@dataclass(frozen=True)
class Section:
    legend: str
    rows: Sequence[Row]
    note: str = ""


@dataclass(frozen=True)
class Action:
    """A button of the toolbar and of the bottom of the page. `path`: posted there with its token only;
    without one, it sends the page's form with action=`value`."""

    label: str
    icon: str = "test"
    value: str = ""
    path: str = ""
    hidden: Mapping[str, str] = field(default_factory=dict)


def revision(*parts: object) -> str:
    """A short digest of an entry as its page shows it: a save over a newer one is refused."""
    return hashlib.sha256(repr(parts).encode()).hexdigest()[:20]


def read(wanted: Iterable[Field], form) -> tuple[dict[str, Any], dict[str, Any], dict[str, str]]:
    """(the values typed, the same as their form fields show them again, what is wrong) for a posted form."""
    values: dict[str, Any] = {}
    texts: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for f in wanted:
        if f.kind == "checks":
            offered = [value for value, _name in f.choices]
            typed = set(form.getlist(f.name))
            values[f.key] = texts[f.key] = tuple(v for v in offered if v in typed)
            continue
        raw = str(form.get(f.name) or "")
        if f.kind in SECRETS:
            values[f.key], texts[f.key] = raw.strip() if f.kind == "secret" else raw, ""
            continue
        texts[f.key] = raw[:setting_fields.MAX_PEM_SHOWN]
        try:
            values[f.key] = setting_fields.parse(f, raw)
        except FieldProblem as problem:
            errors[f.key] = problem.message
            values[f.key] = None
            continue
        if f.required and values[f.key] in ("", [], None):
            errors[f.key] = f.error or "This field is required."
    return values, texts, errors


def shown(f: Field, value: Any) -> Any:
    """A stored value as its form field shows it."""
    if f.kind == "checks":
        return tuple(str(v) for v in value or ())
    if f.kind in SECRETS:
        return ""
    return setting_fields.as_text(f, value)


def set_when(info: tuple[str, str | None] | None, when) -> str:
    """Under a password: whether one is set, when and by whom."""
    if info is None:
        return "not set."
    at, by = info
    return f"set on {when(at)}{f' by {by}' if by else ''}. Leave the field empty to keep it."


def sentence(text: object) -> str:
    """A message of the core (lower case, no full stop) as the Status box says it."""
    text = str(text).rstrip(".")
    return f"{text[:1].upper()}{text[1:]}."


class EntryPages:
    """The configuration pages' common parts (a mixin of AdminViews)."""

    def _entry(self, session: Session, status: int = 200, *, title: str, path: str, back: str, sections: Sequence[Section],
               new: bool = False, facts: Sequence[tuple[str, str, str]] = (), facts_legend: str = "",
               errors: Mapping[str, str] | None = None, error: str = "", digest: str = "",
               actions: Sequence[Action] = (), hidden: Mapping[str, str] | None = None, can_delete: bool = True,
               can_save: bool = True, **more: Any) -> Response:
        """`facts`: (label, text, icon or "")."""
        if errors and not error:
            error = setting_fields.refused(len(errors)) + " Nothing was saved."
        return self._render(
            "entry.html", session, status, title=title, path=path, back=back, add_path=f"/{back}/new", new=new,
            sections=sections, facts=facts, facts_legend=facts_legend, error=error, digest=digest, actions=actions, hidden=hidden or {},
            can_delete=can_delete and not new, can_save=can_save,
            required=any(r.field.required for s in sections for r in s.rows),
            **{"chain": [], "cert_host": "", "issued": [], "links": [], **more})

    def _choose(self, session: Session, *, title: str, path: str, back: str, legend: str, label: str, name: str,
                groups: Sequence[tuple[str, Sequence[tuple[str, str]]]], note: str = "", nothing: str = "") -> Response:
        """The first page of “Add New”: what decides the rest. `groups`: [(a group's title or "", [(value, text)])]."""
        return self._render("choose.html", session, title=title, path=path, back=back, legend=legend, label=label,
                            name=name, groups=groups, note=note, nothing=nothing)

    def _confirm(self, session: Session, *, title: str, path: str, question: str, button: str, cancel: str,
                 facts: Sequence[tuple[str, str, str]] = (), legend: str = "",
                 hidden: Mapping[str, str] | None = None) -> Response:
        """The question before an action that cannot be undone, or that cuts a service."""
        return self._render("confirm.html", session, title=title, path=path, question=question, button=button,
                            cancel=cancel, facts=facts, legend=legend or title, hidden=hidden or {})

    async def _entry_form(self, request, back: str, *, max_fields: int = 80):
        """The session and the form of a POST, or the response to send instead."""
        session, refused = await self._guard(request, post=True)
        if refused is not None:
            return None, None, refused
        form, refused = await self._form(request, session, max_files=0, max_fields=max_fields, back=back,
                                         max_part_size=ENTRY_BODY)
        return session, form, refused

    async def _missing(self, session: Session, title: str, back: str, text: str) -> Response:
        return self._render("notfound.html", session, 404, title=title, list_target=back, missing=text)
