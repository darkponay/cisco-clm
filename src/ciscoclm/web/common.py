"""What several pages share: the checks of a post, the words of the core in the Status box, the first page of an addition, the
Delete Selected of a list, the line of a run in progress.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from ciscoapps_client import Session, lists, texts
from ciscoapps_client.forms import Cell, Field, Grid, Group, Row, Typed
from ciscoapps_client.pages import Button
from starlette.requests import Request
from starlette.responses import Response

from ciscoclm.inventory import InventoryError

DELETE = Button("Delete", "delete")  # of the questions
RUN_BUSY = "A run is in progress: try again once it has ended (Runs > Run History)."
SENDING = "The last run is sending its email: load this page again in a moment."  # another one can start after that
INCOMPLETE = "The form is not complete."  # a field of the page is not in it: no page of ours sent it
NOT_KEPT = "What was typed here was not kept (it is never shown again): type it again."  # a token, a key: texts.NOT_KEPT
BIG = {"max_part_size": 256 * 1024}  # read_form(): a form with pasted certificates


def sentence(text: object) -> str:
    """A message of the core (lower case, no full stop) as the Status box says it."""
    text = str(text).rstrip(".")
    return f"{text[:1].upper()}{text[1:]}."


def add_problems(typed: Typed, wanted: Iterable[Field], problems: Mapping[str, str]) -> None:
    """What the core refuses in a record, {key: why}, beside what the form's own checks refused."""
    labels = {f.key: f.label for f in wanted}
    for key, why in problems.items():
        typed.errors.setdefault(key, texts.not_valid(labels[key], why) if key in labels else why)


def in_use(name: str, why: InventoryError) -> str:
    """A record that cannot be deleted, and what uses it."""
    return f"{texts.IN_USE.format(name=name)} {why}"


class Shared:
    """(a part of AdminViews)"""

    async def _posted(self, request: Request, back: str, **limits: int) -> tuple[Any, Any, Response | None]:
        """(the session, the form, None) of a post; or (None, None, the response to send instead). A form that was already sent
        does nothing again, and leads to `back`. `limits`: read_form()'s."""
        session, refused = await self._guard(request, post=True)
        if refused is not None:
            return None, None, refused
        form, refused = await self.read_form(request, session, back=back, **limits)
        return session, form, refused

    def _change(self, when: str, by: str | None) -> str:
        return self.when(when) + (f" by {by}" if by else "")

    def _run_line(self) -> list[tuple[str, Cell]]:
        """While a run lasts, the pages that start one have no button for it: this line instead, that leads to it."""
        engine = self.state.engine
        if engine.running:
            return [("info", Cell("A run is in progress.", to=f"/runs/{engine.running}"))]
        return [("info", SENDING)] if engine.busy else []

    def _first_page(self, session: Session, typed: Typed, field: Field, *, title: str, path: str, topic: str,
                    related: Iterable[tuple[str, str]], legend: str, text: Sequence[str] = ()) -> Response:
        """The first page of an addition: what decides the rest of the record's page."""
        return self.page("ciscoapps/form.html", session, title=title, topic=topic, related=related, new=True,
                         buttons=[Button("Next", "next", action="next")], save=path, method="get",
                         messages=[("error", why) for why in typed.errors.values()],
                         groups=[Group(legend, [Row(field, error=typed.errors.get(field.key, ""))], text=text)])

    def _download(self, name: str, text: str) -> Response:
        """A file to save. `name`: our own words and numbers only, never a typed text."""
        return Response(text, media_type="application/x-pem-file",
                        headers={**self._headers, "Content-Disposition": f'attachment; filename="{name}"'})

    async def _delete_selected(self, request: Request, *, path: str, title: str, topic: str, names: str,
                               related: Iterable[tuple[str, str]], records: Callable[[], Mapping[str, Any]],
                               columns: Sequence[str],
                               row: Callable[[Any], Sequence[Any]], lost: Iterable[tuple[str, str]],
                               delete: Callable[[Session, Any], None]) -> Response:
        """The button Delete Selected of a list: the question, then its answer. `records`: gives {key_of(): the record}; `lost`: what
        goes with them; `delete` raises InventoryError for one that is in use: the others are deleted."""
        session, form, refused = await self._posted(request, back=path)
        if refused is not None:
            return refused
        keys, records = lists.selected(form), records()  # read now: _posted() waited for cisco-apps
        found = [records[key] for key in keys if key in records]
        gone = [("error", texts.gone(lists.split_key(key)[0])) for key in keys if key not in records]
        if not found:
            session.flash += gone or [("error", texts.none_selected(names))]
        elif form.get("action") != "yes":  # the button of the question
            return self.question(
                session, title=title, question=texts.delete_several(names), button=DELETE, path=f"{path}/delete", back=path,
                topic=topic, related=related, messages=[*lost, *gone],
                hidden={"selected": [key for key in keys if key in records]},
                groups=[Group(f"{names} to Delete", grid=Grid(columns, [row(one) for one in found]))])
        elif self.state.engine.busy:
            session.flash.append(("error", RUN_BUSY))
        else:
            kept = []
            for one in found:
                try:
                    delete(session, one)
                except InventoryError as exc:
                    kept.append(("error", in_use(one.name, exc)))
            session.flash += [("info", texts.records_deleted(len(found) - len(kept))), *kept, *gone]
        return self._redirect(path)


def password_row(f: Field, error: str, info: str, typed: bool) -> Row:
    """`info`: when and by whom it was set, "" when it is not; `typed`: in a form that is shown again, so it was lost."""
    lost = texts.NOT_KEPT if f.kind == "password" and f.confirm else NOT_KEPT
    return Row(f, "", error, f"set on {info}" if info else "", note=f"{lost} {f.note}".rstrip() if typed else "")

