# Cisco CLM

Cisco CLM (Cisco Certificate Lifecycle Manager): keeps the certificates of Cisco Unified Communications servers valid, signed by Let's Encrypt or by an internal certificate authority.

Every day, Cisco CLM reads the certificate each server uses. When one nears its
end, the server makes a new key and a certificate request, the authority signs,
and Cisco CLM installs the certificate, tells the servers that connect to this
one to trust its authority, restarts what must restart, and checks what the
server presents then. The private keys never leave the servers. Everything is
set on its config page, which looks and works like CUCM's own administration
pages, as Cisco PDM's, Cisco UMB's and Cisco PRC's.

```
admin's browser ── HTTPS ── Apache ── Cisco CLM ── cisco-apps (login, time zone) ── CUCM publisher
                                          │
              ┌───────────────────────────┼───────────────────────────┐
              ▼                           ▼                           ▼
   Unified CM, IM&P, Unity         Expressway-C, -E          Cisco Meeting Server
   (HTTPS API, SSH)                (HTTPS API)               (MMP: SSH, SFTP)

   signed by: Let's Encrypt (ACME, DNS-01 through your DNS provider) or an internal authority
```

Its configuration is in a database, set on its pages: there is no configuration file to
write. It is installed on the foundation of cisco-apps, next to the other applications, and
shares their login: one login page for all of them, one menu to go from one to another.

> Status: installed on a Debian 13 host next to Cisco PDM and Cisco PRC, where the
> service, the setup, the connections to real servers (Unified CM, IM and Presence,
> Unity Connection, Expressway, Meeting Server) and the reading of their certificates
> work. (Version 0.2, which uses the login of cisco-apps, was not installed there yet.)
> "Test Renewal" passed on Unity Connection, with Let's Encrypt's test service
> and Infomaniak's DNS. No certificate has been installed on a real server yet: that
> part is tested against fakes only (`pytest`). "Not tested" below lists what needs
> checking first.

## What it does, and what it never does

- **Servers > Server**: Cisco Unified CM, IM and Presence Service, Unity
  Connection, Expressway-C and -E, Cisco Meeting Server. A password goes only to
  the server it was typed for: over HTTPS, one that presents the certificate set
  on its page, one Cisco CLM installed, or one a public authority signed; over
  SSH, one with the host key set on its page. There is no "do not verify" option.
  A saved password never follows a change of address or account.
- **Certificates > Certificate**: each certificate with its names, its issuer, the
  services to restart. "Check" reads, "Test Renewal" goes through everything
  except the installation (with Let's Encrypt's test service), "Renew Now" asks
  for a confirmation that names what restarts.
- **Certificates > Certificate Authority**: internal authorities (a root and an
  issuing certificate), created here or brought in. The root key can be downloaded
  encrypted, then deleted from the server.
- **Certificates > DNS Account**: Cloudflare, DigitalOcean, Gandi, Infomaniak, OVHcloud,
  or a DNS server with signed updates (RFC 2136). Any other provider: a CNAME of
  the `_acme-challenge` record to a domain held by one of these.
- **Certificates > Trusted Authorities**: what each trust store holds and lacks. An
  authority is deleted only if an admin marked it "Remove", never because Cisco CLM
  does not know it; Cisco's own never.
- **Runs > Run History**: what each run did, line by line. One run at a time; it goes on
  when the browser leaves, and a run that was cut short is taken up by the next one (a
  certificate already signed is installed, not asked for twice).
- **System > Renewal Schedule, Let's Encrypt Settings, Email Notifications.**

Also:

- Before each request, Cisco CLM reads the CAA records of the domains, as Let's
  Encrypt will: a record that names other accounts stops the renewal with a message
  that says which record to add.
- A certificate that cannot be read is a failure, never a reason to renew it. A
  certificate installed but not in service yet is shown as such, not as valid.
- A server that refuses its password is not asked again in the same run: refusals
  lock accounts.
- At most 5 certificates a week are asked of Let's Encrypt for the same names (its own
  limit).

Not included: other DNS providers (Route 53, Azure, GoDaddy...: delegate the record with
a CNAME instead); users and roles of its own (CUCM decides who is an admin, and every
admin has every right); pages to start and stop services; Webex devices' and phones'
certificates (CAPF, LSC).

## Install on Debian 13 (behind Apache)

Install cisco-apps first (its README.md, "Install on Debian 13"): it installs
every Debian package Cisco CLM needs (Python, git, Apache...), Apache's modules,
the host's two sites and CUCM's images, which Cisco CLM uses and never changes.
Cisco CLM needs cisco-apps level 7 (cisco-apps 1.1.0 or later): the shared login,
and the library with the common parts of the pages. Do its setup too (the connection
to CUCM, the administrators, the time zone): Cisco CLM has none of its own. Cisco
CLM's installer installs no Debian package: its Python libraries (cryptography,
paramiko, dnspython...) come from PyPI, in its own virtual environment, and
cisco-apps' library from the host (`/opt/cisco-apps/src/client`).

Then, as root (`su -` or `sudo -i` first if you log in with another account),
clone Cisco CLM's public repository into `/opt/cisco-clm/src` and run its
installer from there:

```bash
git clone https://github.com/darkponay/cisco-clm.git /opt/cisco-clm/src
bash /opt/cisco-clm/src/deploy/install.sh --dry-run   # what it would do; nothing is changed
bash /opt/cisco-clm/src/deploy/install.sh
```

The installer takes the service's host name from cisco-apps
(`cisco-apps-update --host`), else asks for it (or `--host svc.example.net`),
then:

1. checks that cisco-apps (level 7) is there (`cisco-apps-update --require 7`),
   and stops before any change if it is not, or older: install or upgrade
   cisco-apps first;
2. creates the system user `cisco-clm`;
3. installs cisco-apps' library, then the clone it runs from, `/opt/cisco-clm/src`
   (owned by root), in `/opt/cisco-clm/venv`, and links `/usr/local/bin/cisco-clm` (run from a copy
   elsewhere, it first copies that copy to `/opt/cisco-clm/src`);
4. creates `/var/lib/cisco-clm` (mode 700, owned by `cisco-clm`), the database's
   folder;
5. writes `/etc/cisco-clm/config.toml`, the bootstrap file (see "Configuration
   and secrets"), for that host name. One that is already there is never
   overwritten;
6. installs the systemd unit `cisco-clm.service`, enables it and (re)starts it;
7. Apache: adds `www-data` to the `cisco-clm` group and Cisco CLM's two snippets
   (`/etc/apache2/<site>.d/cisco-clm.conf` and
   `/etc/apache2/<site>-ssl.d/cisco-clm-ssl.conf`, where `<site>` is the site
   cisco-apps made, `cisco-apps-update --site`), and restarts Apache only when they
   or the group changed, after `apache2ctl configtest` (if Apache refuses them,
   they are taken back, the replaced ones from their `.bak`, and Apache is not
   restarted); then writes the product file
   `/etc/cisco-apps.d/cisco-clm.toml` (`shared_login = true`) and runs
   `cisco-apps-update`, which opens the login to Cisco CLM and lists it in the
   "Navigation" menu;
8. checks that the login answers (`cisco-clm check`).

A file already there that differs from Cisco CLM's is shown, and replaced (kept
as `.bak`) unless you say no: the login needs them. The other applications' and
cisco-apps' files are never changed. No secret file at any point: the passwords and
every other setting are set on the config page.

### First setup

Open `https://svc.example.net/`, choose "Cisco Certificate Lifecycle Manager" in
Navigation and log in with a CUCM administrator's account (while cisco-apps is not
set up, that page opens its setup). Then accept Let's Encrypt's agreement (**System >
Let's Encrypt Settings**), add your DNS account, your servers and their certificates,
"Check All", then "Test Renewal" on each. The help (**Help > Contents**, "To begin")
takes you through it.

### Upgrade an existing install

As root: upgrade cisco-apps first when the level Cisco CLM needs changes (its
README.md, "Upgrade"; the installer says so and stops otherwise), then pull the
new version and run the installer again:

```bash
git -C /opt/cisco-clm/src pull --ff-only
bash /opt/cisco-clm/src/deploy/install.sh --dry-run   # nothing is changed
bash /opt/cisco-clm/src/deploy/install.sh
```

An earlier install whose `/opt/cisco-clm/src` is a copy, not a clone: move it
aside (`mv /opt/cisco-clm/src /opt/cisco-clm/src.copy`), clone as in "Install on
Debian 13", run the installer, then delete the old copy.

What the installer does with what it finds:
- `/etc/cisco-clm/config.toml` is left as it is (a setting of the config page
  still in it is ignored: `cisco-clm check` and `cisco-clm settings` name it);
- the systemd unit is replaced by Cisco CLM's; the one it replaces is kept as
  `/etc/systemd/system/cisco-clm.service.old`. Local changes go in a drop-in:
  `systemctl edit cisco-clm`;
- only Cisco CLM's two snippets and its product file are shown and replaced
  (`.bak`), unless you say no;
- cisco-clm is restarted; Apache only if a snippet or the group changed;
- `cisco-apps-update` runs; the command's link is refreshed.

From version 0.1, which had a login page and CUCM settings of its own: set up
cisco-apps first (its wizard). The database is upgraded when the new version starts: the
servers, certificates, authorities, DNS accounts, runs and renewal settings stay; the
CUCM settings, the CUCM account's password, the administrators and the time zone are
deleted, as cisco-apps has its own. That cannot be undone: to be able to go back, copy
`/var/lib/cisco-clm` first (`systemctl stop cisco-clm`, then `cp -a`). In CUCM, the
account `cisco-clm-api` and the `Cisco CLM API` access control group are no longer used,
unless cisco-apps uses that account.

### Uninstall

As root, Cisco CLM's own pieces only, in this order: the service; its snippets
and its product file, then Apache and the menu without them; then its
files and its user:

```bash
systemctl disable --now cisco-clm                # stopped, and no longer started at boot
site=$(cisco-apps-update --site)                 # the sites' folders: <site>.d/ and <site>-ssl.d/
rm -f /etc/apache2/$site.d/cisco-clm.conf /etc/apache2/$site.d/cisco-clm.conf.bak
rm -f /etc/apache2/$site-ssl.d/cisco-clm-ssl.conf /etc/apache2/$site-ssl.d/cisco-clm-ssl.conf.bak
rm -f /etc/cisco-apps.d/cisco-clm.toml /etc/cisco-apps.d/cisco-clm.toml.bak
gpasswd -d www-data cisco-clm                    # Apache no longer opens Cisco CLM's socket
apache2ctl configtest && systemctl restart apache2
cisco-apps-update                                # "Navigation" no longer lists Cisco CLM
cp -a /var/lib/cisco-clm /root/cisco-clm.saved   # only if the database may be needed again
chown -R root:root /root/cisco-clm.saved          # (its user's number may be given to another user)
rm -f /etc/systemd/system/cisco-clm.service /etc/systemd/system/cisco-clm.service.old
rm -rf /etc/systemd/system/cisco-clm.service.d   # a drop-in (systemctl edit cisco-clm), if any
systemctl daemon-reload
rm -f /usr/local/bin/cisco-clm
rm -rf /opt/cisco-clm /etc/cisco-clm /var/lib/cisco-clm   # the clone /opt/cisco-clm/src with it
userdel cisco-clm                                # and its group, cisco-clm (www-data left it above)
```

The database goes with `/var/lib/cisco-clm`: copy it first, as above, if it may
be needed again. It holds the passwords set on the config page, so keep the copy
as private (`/root` is readable by root only). If `database.path` (in
`/etc/cisco-clm/config.toml`) names another folder, copy or delete that database
by hand.

Nothing shared is touched: cisco-apps' sites and their folders, the other
applications' snippets, `/var/www/cisco-apps` and the
Debian packages stay (cisco-apps installed them, for every application). The
certificates installed on the servers stay, and nobody renews them any more.

### Service, Apache and checks

```bash
journalctl -u cisco-clm -f
curl --unix-socket /run/cisco-clm/http.sock http://localhost/health   # ready: the login answers
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' -H 'Host: svc.example.net' http://127.0.0.1/clm/
                                  # 301 to https://svc.example.net/clm/
```

The service listens on the Unix socket `/run/cisco-clm/http.sock`
(`web.listen_socket`). Only members of the `cisco-clm` group (`www-data` joins it)
can reach it. Nothing of Cisco CLM is served on port 80, so `/clm/` on port 80 is only redirected to HTTPS. No
other web application of this host should run as `www-data`, since `www-data`
can open the socket.

While cisco-apps does not answer, the pages say so (nobody can log in), and `/health` says
`"ready": false`. The renewals go on: they use the servers' own accounts, and the time zone
last given.

Run the command line as the `cisco-clm` user, so that the database files keep the
right owner:

```bash
alias cisco-clm='sudo -u cisco-clm /opt/cisco-clm/venv/bin/cisco-clm -c /etc/cisco-clm/config.toml'
cisco-clm check
cisco-clm certificates                      # their end and state, as last read; exit status 1 if one needs a look
```

(`sudo -u cisco-clm cisco-clm check` works too: the installer links
`/usr/local/bin/cisco-clm`, and `/etc/cisco-clm/config.toml` is the default.)

When Cisco CLM renews CUCM's own tomcat certificate, it gives the new one to cisco-apps, so that
the login and the applications that read CUCM recognize it when CUCM presents it.

Network: from this host to the servers, TCP 443 (and 8443 on Unified CM) and 22; to
the Internet, HTTPS to `acme-v02.api.letsencrypt.org`, its test service
`acme-staging-v02.api.letsencrypt.org` and the DNS provider's API; DNS (UDP and TCP 53)
to the servers set on "Let's Encrypt Settings" and to the domains' name servers. If the
internal DNS answers for the same domains itself, set public DNS servers there: Cisco CLM
refuses to renew otherwise, as it would not see the records Let's Encrypt reads.

### Config page (HTTPS)

The config page's address, `web.admin_base_url` (`https://svc.example.net/clm/`), opens
Cisco CLM's About page, through the host's login page (`https://svc.example.net/`,
cisco-apps') when nobody is logged in. That login is the one of every application of
the host: "Navigation" goes from one to another, and Logout ends it everywhere. Who may log
in, how CUCM checks the passwords and how long a session lasts: cisco-apps' README.md.
Cisco CLM asks cisco-apps at each page, on a socket only its system user can reach, and never
sees a password. Every admin manages every server and certificate.

The pages look and work like CUCM's own administration pages, in English only.
Cisco CLM shares the origin `https://svc.example.net` with the other applications: a form's token is worth nothing in another
one, and each has its own HTTPS marker and path.

## The servers' accounts

| Server | Account | Used for |
|---|---|---|
| Unified CM, IM and Presence Service, Unity Connection | the platform administrator (Cisco Unified OS Administration, command line) | certificate requests, certificates and trust stores (HTTPS API), service restarts (SSH) |
| the same, only for CallManager, TVS, CAPF... | an application user with the role Standard CCM Super Users | feature services' restart (Cisco Unified Serviceability's API) |
| Expressway | an administrator: access level Read-write, Web access and API access | requests, certificates, trusted CAs, restart |
| Meeting Server | an MMP administrator | requests, files (SFTP), services |

An account of its own for Cisco CLM on each server makes its actions visible in the
server's audit log.

## Configuration and secrets

Cisco CLM is configured on its config page, with no secret file to fill. Two places:

- **The bootstrap file**, `/etc/cisco-clm/config.toml` (see `config.example.toml`):
  what Cisco CLM needs before its database and pages exist. The installer writes
  it; edit it by hand only to change the config page's address or where Cisco CLM
  listens (then `systemctl restart cisco-clm`): `database.path`, where the service
  listens (`web.listen_socket`, or `web.listen_host`, `web.listen_port` (8088) and
  `web.trusted_proxies`), and `web.admin_base_url`, the config page's own address
  (every form's origin is checked against it).
- **The config page**, for everything else, kept in the database:

  | Page | Settings |
  |---|---|
  | "System > Renewal Schedule" | `renewal.enabled`, `renewal.time`, `renewal.days_before` |
  | "System > Let's Encrypt Settings" | `acme.directory`, `acme.terms_agreed`, `acme.contact`, `acme.dns_servers`, `acme.propagation_seconds`, `acme.preferred_chain` |
  | "System > Email Notifications" | `notify.when`, `notify.recipients`, `notify.sender`, `notify.smtp_host`, `notify.smtp_port`, `notify.security`, `notify.username` and its password |

  Each page shows where each value comes from ("database" or "default") and checks
  the values before saving. A change applies to the next run, without a restart. The
  servers, certificates, authorities and DNS accounts are tables of the same database,
  with pages of their own.

The connection to CUCM, the administrators and the time zone are cisco-apps', set once for
every application (Navigation > Cisco Apps Administration). Cisco CLM keeps the last ones it
was given (no password among them), to start without cisco-apps.

`cisco-clm settings` lists every setting with its value and where it comes from; for a
password, only where it comes from.

Passwords, the DNS accounts' keys, Let's Encrypt's account key and the internal
authorities' private keys are kept in the database as they are, not encrypted: Cisco
CLM makes the database and its `-wal` and `-shm` files readable by the `cisco-clm` user
only (mode 600). Its backups must stay as private: whoever reads one can log in to the
servers and sign certificates. They are never shown again on a page, logged or printed by a command.

Unknown or misspelled settings in the file are refused, so a typo never falls
back to a default silently.

## Commands

```bash
cisco-clm settings                      # every setting the config page sets: its value, where it comes
                                        # from (database, default); a password: where only
cisco-clm check                         # the shared login (cisco-apps) and the database: 1 if the login
                                        # does not answer
cisco-clm certificates                  # the certificates managed, as last read: 1 if one needs a look (for
                                        # a monitoring system)
cisco-clm serve                         # the service (systemd runs it)
```

## Not tested

The renewals are written from Cisco's and Let's Encrypt's documents, and checked only against
fakes. To check on real servers, a test cluster first ("Check", then "Test Renewal", then
"Renew Now" on one certificate):

- Unified CM, IM and Presence Service, Unity Connection: the certificate API's answers when a
  service has no certificate or no request; the restart of each service; a multi-server
  certificate's distribution to the other nodes.
- Expressway: its API's answers with no certificate or no pending request; the ECDSA key sizes;
  the client certificate (from X15.5); the time a restart takes.
- Meeting Server: the wording of `pki match` and SFTP to the MMP; a cluster's Web Bridges.
- Let's Encrypt and each DNS provider, with a real order. The records' propagation at each
  provider.
- An application administrator's password is not tested by "Test Connection", only at the first
  restart that needs it.
- The CUCM look of the new pages next to Cisco PDM's, Cisco UMB's and Cisco PRC's.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e ../cisco-apps/client   # cisco-apps' library, from its clone
.venv/bin/pip install -e '.[test]'
.venv/bin/pytest
```

The login and the pages' common parts are cisco-apps' (`ciscoapps_client`). The settings
pages and the installer are copied from Cisco PRC, itself from Cisco PDM and Cisco UMB; keep
fixes in step with them. The
servers' clients are in `devices/`, the runs in `engine.py`, and `tests/fakenet.py` holds the
servers in memory that the engine's and the pages' tests use.
