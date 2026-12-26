# Work on Cisco CLM

Cisco CLM is a Python application (3.11 or later): Starlette and Jinja2 for the pages, httpx for the servers, Let's
Encrypt and the DNS providers, SQLite for the data. To create an application of your own:
[Create an application](https://github.com/darkponay/cisco-apps/blob/main/docs/developers/README.md).

## Run the tests

From the repository's folder, with a clone of Cisco Apps next to it:

```bash
python3 -m venv .venv
.venv/bin/pip install -e ../cisco-apps/client   # Cisco Apps' library, from its clone
.venv/bin/pip install -e '.[test]'
.venv/bin/pytest
```

On Windows, the same with `.venv\Scripts\` in place of `.venv/bin/`.

- No test needs a network or a real server: `tests/fakenet.py` plays them.
- The tests of the installer run its steps in bash, without changing the computer. Without bash (Git Bash on Windows),
  they are skipped.
- `tests/test_docs_layout.py` checks the sections and the links of these documents. It is the same file in every
  application.

## The code

Cisco Apps' library, `ciscoapps_client`, draws the pages and does the login, the logout and the end of a session.
Cisco CLM describes its fields, columns, buttons and messages, and has no style sheet and no script. How to make a page:
[Cisco Apps' rules for pages](https://github.com/darkponay/cisco-apps/blob/main/docs/developers/pages.md). The
installation follows [its contract](https://github.com/darkponay/cisco-apps/blob/main/docs/developers/contract.md).

The installer is nearly the same code in Cisco PDM, Cisco UMB, Cisco PRC, Cisco CLM and Cisco STM: a correction made in
one belongs in the others too.

| File | What it does |
|---|---|
| `src/ciscoclm/engine.py` | the runs: the daily schedule, the order of the steps, what a failure stops |
| `src/ciscoclm/devices/` | one client for each kind of server: `vos.py` (Unified CM, IM and Presence, Unity Connection), `vos_services.py` (the restart of their services), `expressway.py`, `cms.py` (Meeting Server); `ssh.py` and `tls.py`: which server is trusted |
| `src/ciscoclm/dns/` | `lookup.py` (what the public DNS says, CAA records included), `providers.py` (one class for each DNS provider), `solver.py` (the records of one order) |
| `src/ciscoclm/acme.py`, `ca.py`, `pki.py`, `certinfo.py` | Let's Encrypt, the internal authorities, the requests and the chains, a certificate as read on a server |
| `src/ciscoclm/trust.py`, `anchors/` | the authorities that every server must trust, and Let's Encrypt's certificates |
| `src/ciscoclm/clients.py` | makes the clients of a run: the tests replace this class |
| `src/ciscoclm/inventory.py`, `history.py`, `store.py` | the servers and certificates, the runs, the database |
| `src/ciscoclm/config.py`, `status.py`, `notify.py`, `server.py`, `cli.py` | the settings, the state of a certificate, the emails, the service, the commands |
| `src/ciscoclm/web/views.py` | the application's name, its menus, the table of contents of the online help, the About page |
| `src/ciscoclm/web/settings.py`, `servers.py`, `certificates.py`, `authorities.py`, `dnsaccounts.py`, `runs.py` | the pages, one file for each menu entry (`authorities.py` has the trusted authorities too); `common.py`: what they share |
| `src/ciscoclm/web/templates/` | `help/`, one template per topic, and the two pages that need more than the library's templates: `authority.html` (the root key's own form) and `trust.html` (the trust stores above the list) |
| `deploy/` | the installer, the service, Apache's two files, the product file |
| `tests/fakenet.py` | servers, Let's Encrypt and a DNS in memory, for the tests of the engine and of the pages |

Rules to keep:

- **The database**: a change of its format is a new entry at the end of `MIGRATIONS` in `store.py`. An entry already
  there never changes.
- **A DNS provider**: add its class in `dns/providers.py`, and its entry in `PROVIDERS`. The page and its fields come
  from the class.
- **The help**: a topic is a file of `templates/help/`, listed in the `Help` of `views.py`. What a field is for is
  written once, in the `help` of its `Field`: the topics show it.
- **The look**: a change of the look belongs in the library. It alone names CUCM's images, which Cisco Apps provides.
- **The language**: the pages and the help are in English only.

## Install by hand

To try a version that is not published, on a server with Cisco Apps, as root, from a copy of the repository:

- `cisco-apps-install --folder /root/cisco-clm`: the same as from a link, with the copy of the previous version and the
  way back.
- `bash deploy/install.sh`: the installer alone, without them.

| Option of `deploy/install.sh` | What it does |
|---|---|
| `--dry-run` | says what each step would do, and changes nothing. Any user may run it |
| `--host NAME` | another name for the server than Cisco Apps', at the first installation only |
| `--repo URL` | where to take the code when the script runs alone, outside a copy of the repository |

In a terminal, it asks before it replaces an Apache file or a product file that differs. Cisco Apps runs it without one:
it then takes the default answers.

## Not tested

What was seen on real servers is in the [README](../README.md#status). The rest is written from Cisco's and Let's
Encrypt's documents, and tested only against servers in memory. No certificate was ever installed on a real server.

To check on real servers, begin with test servers and one certificate: **Check**, then **Test Renewal**, then **Renew
Now**. What to look at:

- Unified CM, IM and Presence Service, Unity Connection: what the certificate API answers when a service has no
  certificate or no request; the restart of each service; how a multi-server certificate reaches the other nodes.
- Expressway: what its API answers without a certificate or without a pending request; the sizes of ECDSA keys; the
  client certificate (from X15.5); the time a restart takes.
- Meeting Server: the exact words of `pki match`; the files over SFTP; the Web Bridges of a cluster.
- Let's Encrypt with a real order, and each DNS provider: how long a record takes to reach all its name servers.
- The password of an application administrator: **Test Connection** does not try it. The first restart that needs it
  does.
- The look of the pages next to the ones of the other applications and of CUCM.
