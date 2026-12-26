"""The clients of one run, each made for a server or an account as the database has it now. Tests replace
this one class to run the whole engine without a network."""

from __future__ import annotations

from voiceclm.acme import AcmeClient
from voiceclm.certinfo import CertInfo
from voiceclm.config import ACME_DIRECTORIES
from voiceclm.devices import vos_services
from voiceclm.devices.cms import CmsClient
from voiceclm.devices.errors import DeviceError
from voiceclm.devices.expressway import ExpresswayClient
from voiceclm.devices.tls import server_context
from voiceclm.devices.vos import VosClient, served_certificate
from voiceclm.devices.vos_services import VosShell
from voiceclm.dns.lookup import Lookup
from voiceclm.dns.providers import PROVIDERS, Provider
from voiceclm.inventory import APP_PASSWORD, PASSWORD, DnsAccount, Inventory, Server

TOMCAT_PORT = 443


class Clients:
    def __init__(self, inventory: Inventory) -> None:
        self.inventory = inventory

    def _password(self, server: Server) -> str:
        password = self.inventory.server_secret(server.id, PASSWORD)
        if not password:
            raise DeviceError(f"no password is set for {server.name}: set it on its page")
        return password

    def vos(self, server: Server) -> VosClient:
        return VosClient(server.host, server.username, self._password(server),
                         server_context(*self.inventory.server_anchors(server)))

    def shell(self, server: Server) -> VosShell:
        return VosShell(server.host, server.ssh_port, server.username, self._password(server), server.ssh_host_key)

    async def restart_feature_service(self, server: Server, service: str) -> None:
        """The services Cisco Unified OS's command line cannot restart (CallManager, TVS, CAPF...)."""
        password = self.inventory.server_secret(server.id, APP_PASSWORD)
        if not server.app_username or not password:
            raise DeviceError(f"{service} restarts only through Cisco Unified Serviceability: set the application "
                              f"administrator's account on the page of {server.name}")
        await vos_services.restart_feature_service(server.host, server.app_username, password,
                                                   server_context(*self.inventory.server_anchors(server)), service)

    async def tomcat_presented(self, server: Server) -> CertInfo:
        """What the server's web pages present, read without trusting it: nothing is sent."""
        return await served_certificate(server.host, TOMCAT_PORT, 15.0)

    def expressway(self, server: Server) -> ExpresswayClient:
        return ExpresswayClient(server.host, server.username, self._password(server),
                                server_context(*self.inventory.server_anchors(server)))

    def cms(self, server: Server) -> CmsClient:
        return CmsClient(server.host, server.username, self._password(server), server.ssh_host_key,
                         port=server.ssh_port)

    def acme(self, directory: str, key: str, account: str = "") -> AcmeClient:
        return AcmeClient(ACME_DIRECTORIES[directory], key, account)

    def lookup(self, servers: tuple[str, ...]) -> Lookup:
        return Lookup(servers)

    def provider(self, account: DnsAccount) -> Provider:
        kind = PROVIDERS[account.provider]
        secrets = {f.key: self.inventory.dns_secret(account.id, f.key) or "" for f in kind.fields if f.secret}
        return kind({**account.settings, **secrets})
