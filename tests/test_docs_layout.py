"""The documentation is laid out in the same way in every application: README.md says what the application is for,
docs/setup.md how to set it up, docs/use.md how to use it, docs/troubleshoot.md how to find what is wrong, docs/reference.md
where everything is, docs/develop.md how to work on its code. The same file in voice-apps and in every application."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KEY = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["name"]
APPS = "https://github.com/darkponay/voice-apps/blob/main/"
# Each document's title, and its sections in this order. Others may come between them.
LAYOUT = {
    "README.md": ("{name}", ("What it is for", "What it does", "What it does not do", "How it works", "Documentation",
                             "Status")),
    "docs/setup.md": ("Set up {name}", ("Before you begin", "Install", "First setup", "Check that it works", "Upgrade",
                                        "Uninstall")),
    "docs/use.md": ("Use {name}", ("The pages", "Commands")),
    "docs/troubleshoot.md": ("Troubleshoot {name}", ("First checks", "The pages do not open", "Installation and upgrade",
                                                     "Logs")),
    "docs/reference.md": ("Reference of {name}", ("Settings", "Configuration file", "Files and folders", "Network",
                                                  "The service and Apache", "Passwords and security",
                                                  "What the installer does")),
    "docs/develop.md": ("Work on {name}", ("Run the tests", "The code", "Not tested")),
}
FENCE = re.compile(r"^ *(```|~~~).*?^ *\1 *$", re.M | re.S)


def text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def headings(path: Path) -> list[tuple[int, str]]:
    return [(len(m[1]), m[2].strip()) for m in re.finditer(r"^(#+) (.+)$", FENCE.sub("", text_of(path)), re.M)]


def anchors(path: Path) -> set[str]:
    """The headings' anchors, as GitHub makes them."""
    found: dict[str, int] = {}
    for _, title in headings(path):
        slug = re.sub(r"[^\w\- ]", "", re.sub(r"[`*]", "", title).lower()).replace(" ", "-")
        found[slug] = found.get(slug, 0) + 1
    return {slug if n == 0 else f"{slug}-{n}" for slug, count in found.items() for n in range(count)}


def documents() -> list[Path]:
    return [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]


def app_name() -> str:
    """Voice Apps is voice-apps; the applications' short names stand alone: PDM is voice-pdm."""
    level, name = headings(ROOT / "README.md")[0]
    assert level == 1 and "voice-" + name.lower().removeprefix("voice ") == KEY
    return name


@pytest.mark.parametrize("document", LAYOUT)
def test_every_document_has_the_common_sections_in_order(document):
    title, sections = LAYOUT[document]
    found = headings(ROOT / document)
    assert found[0] == (1, title.format(name=app_name()))
    assert [level for level, _ in found].count(1) == 1
    present = [name for level, name in found if level == 2]
    assert [name for name in present if name in sections] == list(sections)


def test_the_readme_leads_to_every_document():
    readme = text_of(ROOT / "README.md")
    section = readme.split("\n## Documentation\n", 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\| .+ \| \[(.+?)\]\((docs/[^)#]+)\) \|$", section, re.M)
    assert [path for _, path in rows][:5] == list(LAYOUT)[1:]
    seen, queue = set(), [ROOT / "README.md"]
    while queue:  # from link to link
        path = queue.pop()
        if path in seen:
            continue
        seen.add(path)
        for target in re.findall(r"\]\(([^)#\s]+\.md)(?:#[^)]*)?\)", FENCE.sub("", text_of(path))):
            if "://" not in target:
                queue.append((path.parent / target).resolve())
    assert set(documents()) <= seen


def test_every_link_between_the_documents_leads_somewhere():
    wrong = []
    for path in documents():
        for target in re.findall(r"\]\(([^)\s]+)\)", FENCE.sub("", text_of(path))):
            if "://" in target:
                continue
            name, _, anchor = target.partition("#")
            other = (path.parent / name).resolve() if name else path
            if not other.exists() or anchor and anchor not in anchors(other):
                wrong.append(f"{path.relative_to(ROOT).as_posix()}: {target}")
    assert wrong == []


def test_what_the_code_says_of_the_documentation_is_there():
    """`docs/setup.md, "Upgrade"` in a message or a comment: that document has that section. (voice-apps' documents, quoted by
    an application: only that the name is one of theirs.)"""
    wrong, files = [], [path for folder in ("bin", "deploy", "src", "client", "tests") if (ROOT / folder).is_dir()
                        for path in (ROOT / folder).rglob("*")
                        if path.suffix in (".py", ".sh", ".conf", ".html", ".service", ".toml", "")
                        and path.is_file() and path != Path(__file__).resolve() and "__pycache__" not in path.parts
                        and not any(part.endswith(".egg-info") for part in path.parts)]
    for path in files:
        text = re.sub(r"\s*\n[#\s]*", " ", text_of(path)).replace('\\"', '"')
        for m in re.finditer(r'(\S+ )?((?:docs/)[\w/.-]+\.md)(?:, ["“]([^"”]+)["”])?', text):
            theirs = KEY != "voice-apps" and re.search(r"voice-apps'|\bits\b", m[1] or "", re.I)
            if theirs:
                if m[2] not in (*LAYOUT, "docs/developers/README.md", "docs/developers/contract.md",
                                "docs/developers/pages.md"):
                    wrong.append(f"{path.relative_to(ROOT).as_posix()}: {m[0]}")
            elif not (ROOT / m[2]).is_file() or m[3] and m[3] not in [name for _, name in headings(ROOT / m[2])]:
                wrong.append(f"{path.relative_to(ROOT).as_posix()}: {m[0]}")
    assert wrong == []


def test_no_line_is_too_long_to_read():
    """Tables, code and links aside."""
    for path in documents():
        for number, line in enumerate(FENCE.sub("", text_of(path)).split("\n"), 1):
            assert len(line) <= 120 or line.lstrip().startswith("|") or "](" in line, f"{path.name}: {line[:80]}"
