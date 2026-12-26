# Reference of Cisco CLM

Where everything is, and how Cisco CLM behaves exactly. To do something: [Use](use.md). When something is wrong:
[Troubleshoot](troubleshoot.md).

## Settings

The settings are set on the pages, and kept in the database. `sudo -u cisco-clm cisco-clm settings` lists them all, with
the names below, their value and where it comes from: "database" (set on a page) or "default". For a password, it tells
only where it comes from.

| Page | Field | Setting | Default | Values |
|---|---|---|---|---|
| **System > Renewal Schedule** | Daily Renewal | `renewal.enabled` | Enabled | Enabled or Disabled |
| | Time of Day | `renewal.time` | 03:30 | a time like 03:30, in the time zone set on Cisco Apps Administration |
| | Renew Before the End | `renewal.days_before` | 30 | 1 to 80 days |
| **System > Let's Encrypt Settings** | Let's Encrypt Service | `acme.directory` | Production | Production, or Test (nothing is installed): Let's Encrypt's staging service, whose certificates are trusted by nobody |
| | Subscriber Agreement Accepted | `acme.terms_agreed` | not checked | checked or not |
| | Contact Address | `acme.contact` | empty | an email address |
| | DNS Servers | `acme.dns_servers` | empty: this server's own | IP addresses, one per line |
| | DNS Propagation | `acme.propagation_seconds` | 900 | 60 to 3600 seconds |
| | Preferred Root | `acme.preferred_chain` | empty: the one Let's Encrypt proposes | the common name of a root certificate |
| **System > Email Notifications** | Send an Email | `notify.when` | Never | Never; On warnings and failures; On changes, warnings and failures; After every run |
| | To | `notify.recipients` | empty | email addresses, one per line |
| | From | `notify.sender` | empty | an email address |
| | Mail Server | `notify.smtp_host` | empty | its name, as written in its certificate |
| | Port | `notify.smtp_port` | 587 | 1 to 65535: 587 with STARTTLS, 465 with TLS, 25 without encryption |
| | Encryption | `notify.security` | STARTTLS | STARTTLS, TLS or None. A password is never sent without encryption |
| | Mail Account | `notify.username` | empty: no login | the account's name |
| | Mail Account Password | | not set | the password of this account |

- The page shows each default beside its field, as the **Suggested Value**.
- A change applies to the next run, without a restart.
- The values are checked before they are saved.
- A save over another administrator's newer change is refused.
- **Set to Default** puts the suggested values on the page. What has none stays as it is: the agreement, the addresses,
  the DNS servers, the mail server and its account. Nothing is saved before **Save**.
- A value equal to its default is not kept in the database: if a later version has a better default, you get it.
- The servers, the certificates, the authorities and the DNS accounts are in the same database, with pages of their own.

The connection to CUCM, the administrators and the time zone are set once for all the applications, on Cisco Apps
Administration. Cisco CLM keeps the last CUCM settings and time zone it received, without a password, to start without
Cisco Apps.

## Configuration file

`/etc/cisco-clm/config.toml` holds only what Cisco CLM needs before its database and its pages exist. The installer
writes it once, from `config.example.toml`, and never changes it afterwards. No password is in it. After a change by
hand: `systemctl restart cisco-clm`.

| Setting | As installed | What it is |
|---|---|---|
| `database.path` | `/var/lib/cisco-clm/cisco-clm.db` | the database, an absolute path |
| `web.listen_socket` | `/run/cisco-clm/http.sock` | the Unix socket where Apache reaches the service |
| `web.listen_host` | `127.0.0.1` | the TCP address, used only when `web.listen_socket` is empty |
| `web.listen_port` | `8088` | the TCP port, in the same case |
| `web.trusted_proxies` | `127.0.0.1`, `::1` | over TCP only: the addresses Apache connects from. The pages refuse any other address |
| `web.admin_base_url` | `https://svc.example.net/clm` | the address of the pages, with the name of your server. The origin of every form is checked against it. Empty: no pages |

- An unknown or misspelled setting is an error, never ignored: the service does not start, and `cisco-clm check` says
  why.
- A setting of the pages, or of Cisco Apps, written in this file is ignored: `cisco-clm check` and `cisco-clm settings`
  name it.
- **Another name for the server**: only when Cisco Apps was installed again under this name (`cisco-apps-update --host`
  prints it). Change it in `web.admin_base_url`, then install Cisco CLM again, with the same link: its Apache files are
  written for this name. Only the name may change: Apache serves the pages at `/clm/`.
- **Another folder for the database**: it must belong to the user `cisco-clm`. The service may only write in
  `/var/lib/cisco-clm`: allow the other folder with `systemctl edit cisco-clm`, and the lines `[Service]` and
  `ReadWritePaths=/the/folder`.
- **Leave `web.listen_socket` as it is**: Cisco CLM's two Apache files name this socket, and each upgrade writes these
  files again.
- `CISCO_CLM_CONFIG` in the environment, or `-c FILE`, names another file for a command.

## Certificates and services

Cisco CLM renews these certificates. A new certificate's page proposes the services below; you can change them.

| Server | Certificate | Services restarted |
|---|---|---|
| Cisco Unified CM | tomcat, tomcat-ECDSA | Cisco Tomcat |
| | CallManager, CallManager-ECDSA | Cisco CallManager, Cisco Tftp, Cisco CTIManager |
| | TVS | Cisco Trust Verification Service |
| | CAPF | Cisco Certificate Authority Proxy Function |
| IM and Presence Service | tomcat, tomcat-ECDSA | Cisco Tomcat |
| | cup, cup-ECDSA | Cisco SIP Proxy, Cisco Presence Engine |
| | cup-xmpp, cup-xmpp-ECDSA | Cisco XCP Router |
| | cup-xmpp-s2s, cup-xmpp-s2s-ECDSA | Cisco XCP XMPP Federation Connection Manager |
| Cisco Unity Connection | tomcat, tomcat-ECDSA | Cisco Tomcat |
| Cisco Expressway-C, -E | the server certificate, and its copy as client certificate | the whole Expressway |
| Cisco Meeting Server | one for webadmin, callbridge, webbridge3 | the services selected |

- **Multi-server**: tomcat, CallManager, cup-xmpp and cup-xmpp-s2s, and their ECDSA forms.
- **cup-xmpp and cup-xmpp-s2s**: the server fills in the names of the request by itself. Cisco CLM does not check them
  against the names of the page.
- **Names**: 100 at most. Let's Encrypt signs for full DNS names, not for IP addresses.
- **Expressway keys**: RSA 2048, 3072 or 4096, or ECDSA 256, 384 or 521. The country, state or province, locality and
  organization are required in its request.
- **Meeting Server**: RSA 2048 only. Its files are `NAMEa` and `NAMEb` in turn: `.key`, `.csr`, `.crt`, `-fchain.pem`
  (the certificate and its chain), and `-c2w.pem` (what Call Bridge and Web Bridge trust of each other). Its request
  takes no space in the organization, locality and the like.
- **Renew Before the End** of one certificate: 80 days at most for Let's Encrypt, 3650 for an internal authority.
- **Internal authorities**: RSA 4096. The root lasts 30 years, the issuing certificate 15 years, the servers'
  certificates 825 days by default (1 to 3650), and never longer than the issuing certificate.

## What a renewal does

A certificate is due when it has fewer days left than set, when another authority than the one chosen signed it, or when
a name was added on its page since the last one issued through Cisco CLM.

The order of a run:

1. The trust stores of the servers receive the authorities they lack.
2. The certificates of Unified CM, IM and Presence Service and Unity Connection are renewed, one after the other.
3. Then the ones of the Expressways, without a restart.
4. Then the ones of the Meeting Servers.
5. At the end, the Expressways restart together.

The steps for one certificate:

1. Cisco CLM reads the certificate. Without a reading, it stops: a failure is never a reason to renew.
2. The server makes a new key and a certificate request. The key never leaves the server. On an Expressway, a pending
   request is replaced, and the Expressway's own ACME client is turned off: it would renew over this certificate.
3. For Let's Encrypt, Cisco CLM checks that its DNS servers are not internal ones, then the CAA records of the domains.
   It writes the `_acme-challenge` records, waits until all the name servers have them, and removes them at the end.
   If no name server of the domain answers it directly, what the DNS servers set see counts.
4. The authority signs. Cisco CLM checks that the certificate has the names wanted and matches the request.
5. The server itself, the ones selected in **Also Trusted By**, and all the Expressways receive the authority.
6. The certificate is installed. If **Put in Service** is checked, the services restart, on the publisher first, then on
   the servers of **Also Restart On**.
7. Cisco CLM reads the result: the certificate that the server presents (tomcat, Expressway), or the one that it has
   installed (the others). On a Meeting Server, it is the file that the services are set to use.

| Limit | Value |
|---|---|
| Certificates asked of Let's Encrypt for exactly the same names | 5 in 7 days |
| One certificate, all its steps | 2 hours |
| The web pages of a server after the restart of Cisco Tomcat | 5 minutes |
| An Expressway after its restart | 15 minutes |
| Start of the daily run after its time | 10 minutes: later, the run of the day is not done |
| Runs kept | 400 days |

A certificate already signed and not installed yet is used by the next run, not asked for a second time. If a restart of
services failed, the next daily renewal restarts them.

When Cisco CLM renews CUCM's own tomcat certificate, it gives the new one to Cisco Apps. The login and the applications
that read CUCM then recognize CUCM without a pause.

## DNS providers

| Provider | What to give | Rights needed |
|---|---|---|
| Cloudflare | an API token | Zone > Zone > Read and Zone > DNS > Edit |
| DigitalOcean | a personal access token | domain:read, domain:create and domain:delete |
| Gandi LiveDNS | a personal access token | manage the domains' technical configurations |
| Infomaniak | an API token | dns:read and dns:write |
| OVHcloud | the region, an application key, its secret, a consumer key | GET, POST and DELETE on `/domain/zone/*` |
| DNS server (RFC 2136 updates) | its IP address and port (53), the TSIG key's name, algorithm and secret | to change the TXT records of the zone |

A name goes to the account that has the closest domain. A CNAME of the `_acme-challenge` record is followed.

## Files and folders

| Path | What it is |
|---|---|
| `/opt/cisco-clm/src` | the code, owned by root |
| `/opt/cisco-clm/venv` | its Python environment |
| `/usr/local/bin/cisco-clm` | the command, a link into this environment |
| `/etc/cisco-clm/config.toml` | the [configuration file](#configuration-file): root writes it, the group `cisco-clm` reads it (mode 640) |
| `/var/lib/cisco-clm/` | the folder of the database, for the user `cisco-clm` only (mode 700) |
| `/var/lib/cisco-clm/cisco-clm.db`, `-wal`, `-shm` | the database: the settings, the servers with their passwords, the certificates, the authorities and their keys, the runs (mode 600) |
| `/run/cisco-clm/http.sock` | the socket where Apache reaches the service |
| `/run/cisco-apps.d/cisco-clm/apps.sock` | the socket where Cisco CLM asks Cisco Apps who is logged in |
| `/etc/systemd/system/cisco-clm.service` | the service. `cisco-clm.service.old`: the one it replaced |
| `/etc/cisco-apps.d/cisco-clm.toml` | the product file: Cisco Apps reads it for the login and the **Navigation** menu |
| `/etc/apache2/svc.d/cisco-clm.conf` | Apache, port 80: sends `/clm/` to HTTPS |
| `/etc/apache2/svc-ssl.d/cisco-clm-ssl.conf` | Apache, port 443: the pages |
| `/var/backups/cisco-apps/cisco-clm/` | Cisco Apps' copy of the previous version and of its database |

`svc` is the first part of the server's name: `cisco-apps-update --site` prints it. A file of Apache or a product file
that the installer replaced is kept next to it, as `.bak`.

**To copy the database yourself**, as root: `systemctl stop cisco-clm` (no run may be in progress),
`cp -a /var/lib/cisco-clm /root/cisco-clm.saved`, then `systemctl start cisco-clm`. Keep the copy as private as the
original.

## Network

| From | To | Port | For |
|---|---|---|---|
| the administrators' browsers | this server | TCP 443 | the pages (TCP 80 only sends to 443) |
| this server | Unified CM, IM and Presence Service, Unity Connection | TCP 443 | the certificates and the trust stores; what the web pages present |
| this server | Unified CM, IM and Presence Service, Unity Connection | TCP 22 | the command line (SSH), to restart services |
| this server | Unified CM, IM and Presence Service | TCP 8443 | Cisco Unified Serviceability, to restart CallManager, TVS, CAPF and other feature services |
| this server | Expressway | TCP 443 | its API and its web pages |
| this server | Meeting Server | TCP 22 | the MMP (SSH and SFTP) |
| this server | `acme-v02.api.letsencrypt.org`, `acme-staging-v02.api.letsencrypt.org` | TCP 443 | Let's Encrypt, and its test service |
| this server | the DNS provider: `api.cloudflare.com`, `api.digitalocean.com`, `api.gandi.net`, `api.infomaniak.com`, or for OVHcloud `eu.api.ovh.com`, `ca.api.ovh.com`, `api.us.ovhcloud.com` | TCP 443 | the DNS records |
| this server | your own DNS server (RFC 2136) | TCP 53, or the port set | the DNS records |
| this server | the DNS servers set on **System > Let's Encrypt Settings**, and the domains' name servers | UDP and TCP 53 | what the Internet sees of the domains |
| this server | the mail server | TCP 587, 465 or 25 | the emails |
| this server | GitHub and PyPI | TCP 443 | the installation and the upgrades only |

The servers never connect to Cisco CLM. The SSH port of a server is set on its page. An internal authority needs neither
Let's Encrypt nor a DNS provider.

If your internal DNS answers for the same domains, set public DNS servers: without them, Cisco CLM refuses to renew,
because it would not see the records that Let's Encrypt reads.

## The service and Apache

The service, `cisco-clm`, runs as the system user `cisco-clm`. systemd starts it at boot, and again 5 seconds after a
failure. Your own changes to the service go in `systemctl edit cisco-clm`: the installer replaces the service's file.

It starts without Cisco Apps, and the daily renewal goes on without it: it uses the servers' own accounts, and the last
time zone received. The pages then say that the login does not answer. A stop of the service cuts a run in progress: it
is shown as "Interrupted", and the next run goes on from there.

Its state, on the server:

```bash
curl --unix-socket /run/cisco-clm/http.sock http://localhost/health
```

| Key | What it says |
|---|---|
| `ready` | true when the login answers (HTTP 200), false otherwise (HTTP 503) |
| `login (cisco-apps)` | "answers", "does not answer" or "not asked yet" |
| `run in progress` | true or false |
| `last run` | "Successful", "Failed"... or null when there was none |

Apache does not publish this address.

Apache serves the pages at `https://svc.example.net/clm/` and sends them to the socket. The same address on port 80 is
only redirected to HTTPS:

```bash
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' -H 'Host: svc.example.net' http://127.0.0.1/clm/
# 301 https://svc.example.net/clm/
```

Apache waits 30 seconds for a page at most. What takes longer, a run or a connection test, goes on in the service, and
its page follows it. CUCM's images come from Cisco Apps' folder, `/var/www/cisco-apps/cucm/`: the pages work without
them.

The login page, the sessions and the two sites of Apache are Cisco Apps':
[its reference](https://github.com/darkponay/cisco-apps/blob/main/docs/reference.md).

## Passwords and security

- **The database holds secrets**: the servers' passwords, the DNS providers' keys, the mail account's password, Let's
  Encrypt's account key and the private keys of the internal authorities. They are not encrypted. Only the `cisco-clm`
  user can read the database. Whoever reads a copy of it can log in to the servers and sign certificates: keep the
  backups as private.
- A password is never shown again on a page, printed by a command or written in the log.
- A password goes only to the server it was typed for. Over HTTPS, the server must present the certificate set on its
  page or one installed by Cisco CLM. When none is set, one signed by a public authority is accepted too. Over SSH, it
  must have the host key set on its page. There is no option to skip this.
- A saved password never follows a change of address or account: the page asks for it again.
- The private keys of the servers' certificates never leave the servers. The file of **Download** never holds a key.
- After a refused password, nothing more is sent to this server with this account in the same run.
- Who may log in is decided in CUCM, for all the applications:
  [administrators](https://github.com/darkponay/cisco-apps/blob/main/docs/use.md#administrators). Cisco CLM asks Cisco
  Apps at each page, on a socket that only its system user can reach, and never sees the password of an administrator.
- Every form carries a token of the session, worth nothing in another application, and its origin is checked.
- The socket of the service is open to the `cisco-clm` group only, which Apache's user (`www-data`) joins. No other web
  application of this server should run as `www-data`: it could open the socket too.

## What the installer does

Cisco Apps runs `deploy/install.sh`, as root. In this order:

1. It stops before any change if the server does not run Debian 13, or if Cisco Apps is missing or older than level 8
   (`cisco-apps-update --require 8`).
2. It creates the system user `cisco-clm`.
3. It copies the code to `/opt/cisco-clm/src`. It installs Cisco Apps' library and Cisco CLM in `/opt/cisco-clm/venv`:
   their Python libraries come from PyPI. It links `/usr/local/bin/cisco-clm`.
4. It creates `/var/lib/cisco-clm`, the folder of the database.
5. It writes `/etc/cisco-clm/config.toml` for the server's name, which Cisco Apps gives (`cisco-apps-update --host`). A
   file already there is kept, and its name too.
6. It installs `cisco-clm.service`, enables it and restarts it. The file it replaces is kept as `cisco-clm.service.old`.
7. It adds `www-data` to the group `cisco-clm`, and writes the two Apache files. It restarts Apache only when these
   files or the group changed, after `apache2ctl configtest`. If Apache refuses the files, they are taken back.
8. It writes the product file, `/etc/cisco-apps.d/cisco-clm.toml`, and runs `cisco-apps-update`: the login then knows
   Cisco CLM, and **Navigation** lists it.
9. It checks that the login answers (`cisco-clm check`).

An Apache file or a product file that differs from Cisco CLM's is replaced, and kept as `.bak`: the login needs the ones
of this version.

It asks nothing. The Debian packages, Apache's modules, the two sites, their certificate and CUCM's images are Cisco
Apps': this installer never changes them, nor the files of the other applications.
