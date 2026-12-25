"""The little that vos_services.py needs to talk to Cisco Unified Serviceability's SOAP service (its requests are written
by hand: Cisco's WSDL files are large and must be downloaded from CUCM), and what every client of a server shares."""

from __future__ import annotations

import base64
from xml.etree.ElementTree import Element

SOAP_ENV = "http://schemas.xmlsoap.org/soap/envelope/"


def url_host(host: str) -> str:
    """Host as written in a URL: IPv6 addresses go in brackets."""
    return f"[{host}]" if ":" in host else host


def basic_auth_header(userid: str, password: str) -> str:
    raw = f"{userid}:{password}"
    try:
        data = raw.encode("iso-8859-1")
    except UnicodeEncodeError:
        data = raw.encode("utf-8")
    return "Basic " + base64.b64encode(data).decode("ascii")


def local(tag: str) -> str:
    """Tag name without its {namespace}."""
    return tag.rsplit("}", 1)[-1]


def child_text(el: Element, name: str) -> str | None:
    child = next((c for c in el if local(c.tag) == name), None)
    if child is None or child.text is None:
        return None
    return child.text.strip()


def find(el: Element, name: str) -> Element | None:
    """First descendant (any depth) with this local name."""
    for d in el.iter():
        if d is not el and local(d.tag) == name:
            return d
    return None
