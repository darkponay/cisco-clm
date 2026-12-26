"""Servers, Let's Encrypt and DNS in memory, for the tests of the engine and of the pages.

Each fake keeps what a real one would (certificates, requests, trust stores) and a log of what was asked, so
a test can check the order of things. Certificates are real ones, signed by two authorities made once.
"""

from __future__ import annotations

from functools import cache

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from voiceclm import ca, pki, trust
from voiceclm.acme import AcmeError
from voiceclm.certinfo import CertInfo, from_pem
from voiceclm.devices.errors import DeviceAuthError, DeviceError
from voiceclm.dns.lookup import Caa
from voiceclm.inventory import Certificate, DnsAccount, Inventory, Server
from voiceclm.store import Store

ACCOUNT = "https://acme-v02.api.letsencrypt.org/acme/acct/1"


@cache
def authority(name: str, organization: str) -> tuple[str, str, str, str]:
    return ca.create(f"{name} Root", name, {"organization": organization, "country": "US"}, bits=2048)


def public() -> tuple[CertInfo, CertInfo, str]:
    """A stand-in for Let's Encrypt: (root, issuing certificate, issuing key)."""
    root, issuing, key, _root_key = authority("YR1", "Let's Encrypt")
    return from_pem(root)[0], from_pem(issuing)[0], key


def request(common_name: str, names=()) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    wanted = dict.fromkeys([common_name, *names])
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in wanted]), False)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())


def public_certificate(common_name: str, names=(), days: int = 90) -> CertInfo:
    root, issuing, key = public()
    return ca.sign_request(request(common_name, names), root, issuing, key, days).leaf


def refresh(cert: CertInfo) -> str:
    return cert.pem


class Box:
    """What one server holds."""

    def __init__(self, cert: CertInfo | None = None) -> None:
        self.installed: dict[str, CertInfo | None] = {}
        self.default = cert
        self.presented: CertInfo | None = cert
        self.client: CertInfo | None = cert
        self.requests: dict[str, str] = {}
        self.stores: dict[str, list[CertInfo]] = {}
        self.refuses = False  # its password
        self.fails: set[str] = set()  # operations that answer an error
        self.feature: set[str] = set()  # services its command line does not know
        self.native_acme = True
        self.clustered = False
        self.files: dict[str, bytes] = {}
        self.uses: dict[str, tuple[str, str]] = {}  # Meeting Server: service -> (key, certificate)


class Net:
    """All the servers, by address."""

    def __init__(self) -> None:
        self.boxes: dict[str, Box] = {}
        self.log: list[str] = []
        self.caa: list[Caa] = []
        self.inside = ""  # the zone an internal DNS answers for itself
        self.acme_fails = ""

    def did(self, box: Box, host: str, what: str) -> None:
        self.log.append(f"{host}: {what}")
        if box.refuses:
            raise DeviceAuthError(f"{host} refuses the account admin or its password")
        for name in box.fails:
            if what.startswith(name):
                raise DeviceError(f"{host}: {name} failed", status=500)


class _Client:
    def __init__(self, net: Net, host: str) -> None:
        self.net, self.host, self.box = net, host, net.boxes[host]

    def did(self, what: str) -> None:
        self.net.did(self.box, self.host, what)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc) -> None:
        pass


class FakeVos(_Client):
    async def identity(self, service):
        self.did(f"read {service}")
        return self.box.installed.get(service, self.box.default)

    async def trust(self, store):
        self.did(f"trust {store}")
        return list(self.box.stores.get(store, ()))

    async def upload_trust(self, stores, pems, description):
        self.did(f"add trust {','.join(stores)}")
        for store in stores:
            self.box.stores.setdefault(store, []).extend(from_pem(p)[0] for p in pems)

    async def delete_trust(self, store, cert):
        self.did(f"remove trust {store}")
        self.box.stores[store] = [c for c in self.box.stores[store] if c.sha256 != cert.sha256]

    async def pending_csr(self, service):
        return self.box.requests.get(service)

    async def generate_csr(self, service, distribution, common_name, sans):
        self.did(f"request {service} {distribution}")
        self.box.requests[service] = request(common_name, sans)
        return self.box.requests[service]

    async def generate_csr_gui(self, service, common_name):
        return await self.generate_csr(service, "gui", common_name, ()), []

    async def delete_csr(self, service):
        self.did(f"discard {service}")
        self.box.requests.pop(service, None)

    async def upload_identity(self, service, pem):
        cert = from_pem(pem)[0]
        assert pki.same_key(pki.load_request(self.box.requests[service]), cert)
        if "install, late" in self.box.fails:  # it answers an error, and does it
            self.box.installed[service] = cert
            raise DeviceError(f"{self.host}: Unknown Error Occured", status=500)
        self.did(f"install {service}")
        self.box.installed[service] = cert


class FakeShell(_Client):
    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        pass

    def service_states(self):
        self.did("service list")
        return {"Cisco Tomcat": "STARTED"}

    def restart_service(self, name, *, say, deadline=660.0):
        if name in self.box.feature:
            return False
        self.did(f"restart {name}")
        say(f"{name} is STARTED")
        if name == "Cisco Tomcat":
            self.box.presented = self.box.installed.get("tomcat", self.box.default)
        return True


class FakeExpressway(_Client):
    async def server_certificate(self):
        self.did("read server")
        return self.box.installed.get("server", self.box.default)

    async def client_certificate(self):
        return self.box.client

    async def served_certificate(self):
        return self.box.presented

    async def trusted_cas(self):
        self.did("trusted")
        return list(self.box.stores.get("trusted CAs", ()))

    async def append_trusted(self, pems):
        self.did("add trusted")
        self.box.stores.setdefault("trusted CAs", []).extend(from_pem(p)[0] for p in pems)
        return len(pems)

    async def remove_trusted(self, cert):
        self.did("remove trusted")
        self.box.stores["trusted CAs"] = [c for c in self.box.stores["trusted CAs"] if c.sha256 != cert.sha256]
        return True

    async def set_native_acme(self, enabled):
        self.did("acme off")
        self.box.native_acme = enabled

    async def delete_csr(self):
        self.did("discard")
        return self.box.requests.pop("server", None) is not None

    async def generate_csr(self, subject, sans, key_length, key_type):
        self.did("request")
        if "server" in self.box.requests:
            raise DeviceError(f"{self.host}: a request is pending", status=409)
        self.box.requests["server"] = request(subject.common_name, sans)
        return self.box.requests["server"]

    async def upload_server_certificate(self, pem):
        self.did("install")
        self.box.installed["server"] = from_pem(pem)[0]
        self.box.requests.pop("server")

    async def copy_server_as_client(self):
        self.did("copy")
        self.box.client = self.box.installed.get("server", self.box.default)

    async def restart(self):
        self.did("restart")
        self.box.presented = self.box.installed.get("server", self.box.default)


class FakeCms(_Client):
    """Its files are kept as the real one's; a key's file holds the request made with it, to match them."""

    def clustered(self):
        self.did("cluster")
        return self.box.clustered

    def live_files(self, service):
        return self.box.uses.get(service, ("old.key", "old.crt"))

    def served_certificate(self, service):
        self.did(f"read {service}")
        name = self.live_files(service)[1]
        return from_pem(self.box.files[name].decode())[0] if name in self.box.files else self.box.default

    def files(self):
        return set(self.box.files)

    def generate_csr(self, slot, common_name, sans, **subject):
        self.did(f"request {slot}")
        csr = request(common_name, sans)
        for ending in (".crt", "-fchain.pem"):
            self.box.files.pop(f"{slot}{ending}", None)
        self.box.files[f"{slot}.key"] = self.box.files[f"{slot}.csr"] = csr.encode()
        return csr

    def put(self, name, data):
        self.did(f"put {name}")
        self.box.files[name] = data

    def get(self, name):
        return self.box.files[name]

    def remove(self, *names):
        self.did(f"remove {names[0]}")
        for name in names:
            self.box.files.pop(name, None)

    def matches(self, key, certificate):
        self.did(f"match {key}")
        return pki.same_key(pki.load_request(self.box.files[key].decode()),
                            from_pem(self.box.files[certificate].decode())[0])

    def c2w_trust(self, service):
        return []

    def apply(self, service, key, certificate, trust=""):
        self.did(f"apply {service}")
        self.box.uses[service] = (key, certificate)


class FakeAcme:
    def __init__(self, net: Net, directory: str, account: str) -> None:
        self.net, self.directory, self.account = net, directory, account

    async def register(self, contact="", *, agreed=False, existing=False):
        self.net.log.append("acme: account")
        self.account = ACCOUNT
        return ACCOUNT

    async def terms(self):
        return "https://letsencrypt.org/documents/example.pdf"

    async def obtain(self, csr, solver, say, preferred_chain=""):
        self.net.log.append(f"acme: obtain from {self.directory}")
        if self.net.acme_fails:
            raise AcmeError(self.net.acme_fails)
        root, issuing, key = public()
        signed = ca.sign_request(csr, root, issuing, key, 90)
        return pki.Signed(signed.leaf, signed.chain[:1])

    async def validate(self, csr, solver, say):
        self.net.log.append("acme: validate")
        if self.net.acme_fails:
            raise AcmeError(self.net.acme_fails)

    async def aclose(self):
        pass


class FakeLookup:
    def __init__(self, net: Net) -> None:
        self.net = net

    async def caa(self, domain):
        return "example.net", self.net.caa

    async def inside(self, name):
        return self.net.inside


class FakeClients:
    def __init__(self, net: Net) -> None:
        self.net = net

    def __call__(self, inventory: Inventory) -> FakeClients:
        return self

    def vos(self, server):
        return FakeVos(self.net, server.host)

    def shell(self, server):
        return FakeShell(self.net, server.host)

    async def restart_feature_service(self, server, service):
        self.net.did(self.net.boxes[server.host], server.host, f"serviceability {service}")

    async def tomcat_presented(self, server):
        return self.net.boxes[server.host].presented

    def expressway(self, server):
        return FakeExpressway(self.net, server.host)

    def cms(self, server):
        return FakeCms(self.net, server.host)

    def acme(self, directory, key, account=""):
        return FakeAcme(self.net, directory, account)

    def lookup(self, servers):
        return FakeLookup(self.net)

    def provider(self, account: DnsAccount):
        raise AssertionError("no record is written: the ACME client is a fake")


class Site:
    """A database with servers and certificates, and the network where they are."""

    def __init__(self, path) -> None:
        self.net = Net()
        self.store = Store(path)
        self.inventory = Inventory(self.store)

    def server(self, name: str, kind: str, cert: CertInfo | None = None, **more) -> int:
        host = f"{name}.example.net"
        self.net.boxes[host] = Box(cert or public_certificate(host, days=10))
        if kind == "cms":
            more.setdefault("ssh_host_key", "SHA256:" + "A" * 43)
        return self.inventory.save_server(Server(name=name, kind=kind, host=host, username="admin", **more), "test",
                                          {"password": "Example-1", "app_password": "Example-2"})

    def box(self, name: str) -> Box:
        return self.net.boxes[f"{name}.example.net"]

    def certificate(self, server: int, service: str = "tomcat", **more) -> int:
        host = self.inventory.server(server).host
        values = {"name": f"{host.split('.')[0]} {service}", "server_id": server, "service": service, "common_name": host}
        return self.inventory.save_certificate(Certificate(**{**values, **more}), "test")

    def anchors(self) -> list[CertInfo]:
        return [a.cert for a in trust.lets_encrypt()]
