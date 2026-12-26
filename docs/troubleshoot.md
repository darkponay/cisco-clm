# Troubleshoot Cisco CLM

Search this page for the words you see. "..." stands for a name, a number or a reason. Names in capitals stand for the
names of your servers and certificates. The pages say what is wrong in their **Status** box.

## First checks

On the server, as root. The first line that fails says where to look.

```bash
systemctl status cisco-clm --no-pager        # does the service run?
sudo -u cisco-clm cisco-clm check            # what it needs, one line each
curl --unix-socket /run/cisco-clm/http.sock http://localhost/health   # its state: "ready": true when all is well
journalctl -u cisco-clm -n 50 --no-pager     # its log, the last lines
systemctl status cisco-apps --no-pager       # the login page of every application
```

When all is well, `check` shows "cisco-apps answers on ..." on its "Login" line, "OK" on its "Database" line, and no
WARNING.

Without the command line: **System > Installed Applications**, on Cisco Apps Administration, says whether Cisco CLM
runs.

For a certificate, begin with the pages:

1. Open **Certificates > Certificate**. The **Status** column says what is wrong.
2. Open **Runs > Run History**, then the last run that is not "Successful".
3. In "Results", read the line of the certificate. In "Everything It Did", read the lines that say
   "Warning:" or "Error:".

## The pages do not open

A refused page has a heading, for example "This page is not available now." Search for the sentence under it, or for
the heading when there is no sentence.

| What you see | Why | What to do |
|---|---|---|
| The browser finds nothing at `https://svc.example.net/` | Apache or the server is stopped | `apache2ctl configtest`, then `systemctl restart apache2` |
| "The common login of this server does not answer", or `cisco-apps does not answer on ...` from `cisco-clm check` | Cisco Apps' service is stopped: nobody can open the pages. The daily renewal goes on: it does not need the login | `systemctl restart cisco-apps`; its log: `journalctl -u cisco-apps` |
| Apache's "Service Unavailable" at `/clm/` | Cisco CLM's service is stopped. Nothing is renewed meanwhile | `systemctl restart cisco-clm`, then the first checks above |
| The login page comes back again and again | Cisco CLM's Apache file is not the one of its installer | [Install it again](setup.md#install), with the same link |
| "cisco-clm is not among the applications of this server now" | Cisco CLM was installed or upgraded a moment ago, or its product file, `/etc/cisco-apps.d/cisco-clm.toml`, is missing or wrong | Wait a minute. If it stays, install it again, with the same link |
| "HTTPS only." | The request did not come through Cisco CLM's Apache file for HTTPS, or that file was changed. Or Cisco CLM listens on a TCP address, and Apache's address is not in [`web.trusted_proxies`](reference.md#configuration-file) | Open `https://svc.example.net/clm/`. If it stays, install it again, with the same link |
| "Form refused (wrong origin)." | The address in the browser is not the one of `web.admin_base_url`: another name, or the IP address | Open the pages with the server's exact name: `cisco-apps-update --host` prints it |
| "The attempted action was a violation of security protocols and will not be allowed. ...", or "Form refused (expired page)." when you log out | The page was opened before your last login | Open the page again from the menu, then do it again |
| "This form was already sent, or its page is too old: nothing was done again." | A double click, or a page left open for long | Look at the page as it is now, then do it again if needed |
| "Update failed. This server was changed by ... while this page was open. ...", or "... This configuration was changed by another administrator ..." | Another administrator saved the same page | Make your changes again on the page shown, then **Save** |
| "The settings saved in the database cannot be used: the page shows those in service. ..." | The database was changed by hand | **Saved Settings That Cannot Be Used** lists the saved values. Correct the fields on their page, then **Save** |
| "No email sent: the settings saved cannot be used (...): save System > Email Notifications again" | The same, for the mail settings: nothing is sent, so that the mail account's password goes to no other server | The same, on **System > Email Notifications** |
| "... could not be deleted because it is in use. ..." | A certificate still needs what you delete | Change or delete the certificates named, then try again |
| "The item with key "3" was not found in the database. Please select another item to view." | The server, the certificate or the account was deleted meanwhile | Go back to the list |
| "A run is in progress: try again once it has ended (Runs > Run History)." | The servers and certificates cannot be deleted during a run | Wait for its end on **Runs > Run History** |
| "The rights cannot be checked: the list of administrators could not be read from CUCM for 15 minutes" | CUCM does not answer Cisco Apps. Your session is still there | [Cisco Apps' table on CUCM](https://github.com/darkponay/cisco-apps/blob/main/docs/troubleshoot.md#cucm) |
| "The requested page does not exist." | The address is not one of Cisco CLM's: an old bookmark, for example | "click here", on this page, opens the About page |
| "An error has occurred" | Cisco CLM made a mistake: its log says which one | `journalctl -u cisco-clm -n 50 --no-pager`. Load the page again; if it stays, `systemctl restart cisco-clm` |
| "Not Found" at `/clm/` | `web.admin_base_url` is empty in `/etc/cisco-clm/config.toml`: there are no pages then | [Set it](reference.md#configuration-file), then `systemctl restart cisco-clm` |
| Your password is refused, nobody can log in | The login page is Cisco Apps' | [Its own table](https://github.com/darkponay/cisco-apps/blob/main/docs/troubleshoot.md#nobody-can-log-in) |
| CUCM's images are missing | They are Cisco Apps' | [Its own table](https://github.com/darkponay/cisco-apps/blob/main/docs/troubleshoot.md#images-of-cucm) |

## The service does not start

`journalctl -u cisco-clm -n 50 --no-pager` shows a line that begins with `error:`. When the mistake is in the
configuration file, `sudo -u cisco-clm cisco-clm check` shows it too.

| What you see | Why | What to do |
|---|---|---|
| `configuration file not found: ...` | `/etc/cisco-clm/config.toml` is missing | Install it again, with the same link: the installer writes it |
| `...: invalid TOML: ...` | The file is not well written: a quote is missing, for example | Correct the line that the message names |
| `unknown setting(s) in [web]: ...`, or `unknown section or setting at top level: ...` | A name is misspelled: an unknown name is refused | Correct it: [the settings](reference.md#configuration-file) |
| `web.admin_base_url must be an https:// address such as ...` | This address begins with `http://`, or is not complete | Write it as `https://svc.example.net/clm` |
| `cannot open the database ...`, or `cannot create the database folder ...` | The service cannot write in the folder of `database.path`. It may write in `/var/lib/cisco-clm` only. (`cisco-clm check` does not have this limit: it may say "OK") | Put `/var/lib/cisco-clm/cisco-clm.db` back in `database.path`. For another folder: make the user `cisco-clm` its owner, then `systemctl edit cisco-clm`, and write `[Service]` and `ReadWritePaths=/the/folder` on two lines |
| `... was created by a newer version of Cisco CLM` | An older version was installed over a newer one, and the newer one changed the database | Install the newer version again |
| `run cisco-clm as the owner of ...`, from a command | The command was run as root. The files it leaves could stop the service | `sudo -u cisco-clm cisco-clm check` |
| `cannot read /etc/cisco-clm/config.toml: Permission denied`, from a command | The command was run by another user | The same |

After a correction: `systemctl restart cisco-clm`.

A warning `config.toml still sets ...`, or `config.toml still has a [cucm] section`, stops nothing. The setting is
ignored: it is on the pages, or on Cisco Apps Administration for what every application shares. Remove it from the file.

## A certificate is not valid

What the **Status** column of **Certificates > Certificate** says:

| What you see | Why | What to do |
|---|---|---|
| "Expires in N days: its renewal is late" | The renewals of the last days failed, or did not run | Read the last runs; if there is none, see "The daily renewal does not run" below |
| "Expired" | No renewal succeeded before the end | Read the last run, correct what it says, then **Renew Now** |
| "Installed, not in service: a restart is needed" | The server still presents the old certificate | See [Installed, but not in service](#installed-but-not-in-service) |
| "Not readable: ..." or "Last check failed: ..." | Cisco CLM could not read the certificate. It never renews one it cannot read | Correct what the text says (address, account, identity), then click **Check** |
| "No certificate installed" | The server has none for this service | **Renew Now**; on a Meeting Server, see [Meeting Server](#meeting-server) |
| "Signed by a test authority" | A certificate of Let's Encrypt's test service was installed by another way | **Renew Now** |
| "Not renewed (disabled)" | **Renew Automatically** is not checked | Check it on the certificate's page |

The daily renewal does not run:

| What you see | Why | What to do |
|---|---|---|
| "The daily renewal is off (System > Renewal Schedule): nothing is renewed by itself." | **Daily Renewal** is "Disabled" | Set it to "Enabled" on **System > Renewal Schedule** |
| No run by "Schedule" on a day | The server or Cisco CLM was stopped at the time set, or another run was in progress. The run is not done later in the day | Nothing: the next one does the work. Or click **Renew What Is Due** |
| It runs at another hour than expected | The time is in the time zone of Cisco Apps Administration | Set the time zone there |
| "There is no certificate to renew: add one on Certificates > Certificate" | No certificate, or none with **Renew Automatically** | [Add one](setup.md#4-add-the-certificates) |

## A run fails

A certificate that fails does not stop the others. The certificate in use stays, and the next run tries again. A
certificate already signed is then installed, not asked for a second time.

| What you see | Why | What to do |
|---|---|---|
| "the certificate installed is not readable: Cisco CLM does not know whether to renew it (“Renew Now” replaces it)" | The certificate is damaged, or of an unknown kind | **Renew Now**, to replace it |
| "the server left NAMES out of its request" | The server chose other names than the ones of the page. Nothing was installed | Correct the names on the certificate's page, or on the server |
| "SERVER presents an expired web certificate, so the publisher cannot send it a multi-server request ..." | A node of the cluster has an expired tomcat certificate | On that node: Cisco Unified OS Administration > Security > Certificate Management, regenerate its tomcat certificate. Then renew again |
| "a certificate request is already pending on it: the test does not replace it ..." | An Expressway has a request that somebody made | Discard it on its page Maintenance > Security > Server certificate, then test again. (A renewal replaces it.) |
| "SERVER may refuse the new certificate: its issuer could not be added there (...)" | A server that connects to this one did not take the new authority | Correct what the text says, then **Update Trust Stores** on **Certificates > Trusted Authorities** |
| "To renew: ..." after a check | The certificate is due | Nothing: the next daily renewal does it. Or **Renew Now** |
| "given up after 2 hours" | A server or the DNS was too slow | Read the lines before, then **Renew Now** |
| "Interrupted" | Cisco CLM stopped during the run | Start it again, or wait for the next daily renewal: it goes on from there |
| "Cisco CLM met an unexpected error ..." | A fault of Cisco CLM | Read its log: `journalctl -u cisco-clm` |
| "A run is in progress already: here it is. Start yours once it has ended." | One run at a time | Wait for its end |

## A server refuses the login, or is not recognized

A server that refused its password is not asked again in the same run: refusals lock accounts. To try again after a
correction, click **Test Connection** on the server's page.

| What you see | Why | What to do |
|---|---|---|
| "HOST refuses the account USER or its password (HTTP 401)", "(SSH)" or "(Cisco Unified OS Administration)" | The password is wrong or changed, or the account is locked. On Unified CM, the account is the platform administrator, not the one of Cisco Unified CM Administration | Log in to the server by hand with this account, then type the password on the server's page |
| "HOST does not allow this to the account USER (HTTP 403)" | The account has not enough rights | Use an administrator with full rights |
| "HOST refuses the account USER or its password (HTTP ...): check the password, and that the account has API access ..." | An Expressway: the password, or **API access** is off | On the Expressway: Users > Administrator accounts |
| "HOST refuses the account USER on its web pages (HTTP ...) ...", "HOST refuses the web login of the account USER ..." | An Expressway: **Web access** is off | On the Expressway: Users > Administrator accounts |
| "SERVER refused its account earlier in this run: not asked again" | The first refusal is above in the run | Correct the first one |
| "no password is set for SERVER: set it on its page" | The server's page is not complete: its State says "To set: ..." | Type the password on **Servers > Server** |
| "HOST refuses the application administrator USER or its password (HTTP 401, Serviceability)" | The second account of the page, the one that restarts CallManager, TVS, CAPF... **Test Connection** does not try it | Correct **Application Administrator** and **Application Password** |
| "HOST does not let the application administrator USER control services (HTTP 403, Serviceability)" | The application user has not the role | In CUCM, give it the role Standard CCM Super Users |
| "SERVICE restarts only through Cisco Unified Serviceability: set the application administrator's account on the page of SERVER" | No application administrator is set | Fill in **Application Administrator** on the server's page |
| "HOST presents a TLS certificate that does not match the one set for it (...): nothing was sent. ...", or, for an Expressway, "... that is not trusted (...): nothing was sent. ..." | No public authority signed it and none is set on the page, it was changed without Cisco CLM, or another machine answers at this address | Click **Use the Certificate Presented**, compare the fingerprint with the server's own, then **Save** |
| "no SSH host key is set for HOST: set it on the server's page" | The key was never set | Click **Use the Host Key Presented**, compare it, then **Save** |
| "HOST presents another SSH host key (...) than the one set for it: nothing was sent. ..." | The server was reinstalled, or another machine answers at this address | Find out why first. Then the same as above |
| "cannot connect to HOST ...", "HOST did not answer in time ...", "no answer from HOST when asked to ..." | The server is stopped, or a firewall is between | Check the address and the [ports](reference.md#network) |
| "nothing answers there: Cisco Tomcat is restarting, or the release is older than 14" | The certificate service of the server does not answer | Wait a few minutes and try again; check the server's release |

## Installed, but not in service

The server has the new certificate, and its services still use the old one.

| What you see | Why | What to do |
|---|---|---|
| "Installed, and in service once restarted: SERVICES" | **Put in Service** is not checked on the certificate's page | Restart these services when you can. Or check **Put in Service**: the next daily renewal restarts them |
| The same line comes back every day after your restart | Cisco CLM sees what the web pages use (tomcat), not what the other services use (CallManager, TVS, cup...) | Nothing: the line ends with the next renewal |
| "installed, but not in service everywhere: restart SERVICE on SERVER" | The restart of this service failed; the line before says why | Correct the cause. The next daily renewal restarts the services again |
| "SERVER still presents another certificate than the one installed: Cisco Tomcat must restart" | The web pages of the server use the old certificate | On the server's command line: `utils service restart Cisco Tomcat` |
| "Installed, and in service once this Expressway restarts" | **Put in Service** is not checked | Restart the Expressway when you can: Maintenance > Restart options |
| "installed, but SERVER did not restart: ..." | The Expressway refused the restart | Restart it by hand, then **Check** |
| "installed, but not in service: ..." | The Expressway did not come back within 15 minutes, or came back with the old certificate | Look at the Expressway, then **Check** |
| "Copied to the server as FILE, not used yet: its services restart when they take it" | **Put in Service** is not checked for a Meeting Server | Check it, then **Renew Now** in a quiet hour |

## Let's Encrypt refuses

| What you see | Why | What to do |
|---|---|---|
| "Let's Encrypt's subscriber agreement is not accepted: read and accept it on System > Let's Encrypt Settings" | Nothing is asked of Let's Encrypt before it | Click **Read the Agreement**, then check **Subscriber Agreement Accepted** |
| "the CAA records of DOMAIN do not let this Let's Encrypt account issue for NAME: add this record to DOMAIN in its DNS, next to the others: CAA 0 issue ..." | The domain names the accounts that may sign, and this one is not among them | Add the record given, as it is, next to the others. Then **Check Account and CAA Records** on **System > Let's Encrypt Settings** |
| "Let's Encrypt signs at most 5 certificates a week for the same names, and 5 were: not asked again before DATE" | The limit of Let's Encrypt. The test service does not count | Wait until this date. To try something meanwhile, use **Test Renewal** |
| "Let's Encrypt Settings choose the staging service: choose the production one to renew this certificate" | **Let's Encrypt Service** is "Test (nothing is installed)" | Choose "Production" on **System > Let's Encrypt Settings** |
| "Let's Encrypt did not validate NAME: ..." | Let's Encrypt did not read the record it expected; its own words follow | See the next table. If the name is delegated, check the CNAME of `_acme-challenge` |
| "Let's Encrypt cannot be reached (...)" | This server has no access to the Internet over HTTPS | Open the [ports](reference.md#network) |

Cisco CLM counts only the certificates asked through it. If something else asks for the same names, Let's Encrypt may
refuse earlier, in its own words.

## The DNS

| What you see | Why | What to do |
|---|---|---|
| "the DNS servers Cisco CLM asks answer for DOMAIN themselves, with internal name servers: Let's Encrypt sees another DNS. ..." | Your internal DNS holds the same domain as the public one | Type public servers in **DNS Servers** on **System > Let's Encrypt Settings**, for example 9.9.9.9 and 1.1.1.1 |
| "the DNS gives no answer for NAME (...)" | The DNS server does not answer, or refuses | Check **DNS Servers**, and that the firewall lets UDP and TCP 53 out |
| "no DNS zone found for NAME" | The domain is not in the DNS that Cisco CLM asks | Check the name, then **DNS Servers** |
| "this server has no DNS server set: set one in Let's Encrypt Settings" | Neither the server nor the page has one | Fill in **DNS Servers** |
| "no DNS account holds DOMAIN: add its domain to one (Certificates > DNS Account)" | No account writes in this domain | Add the domain to its account, or [delegate the record](use.md#use-a-dns-provider-that-is-not-in-the-list) |
| "PROVIDER refuses the account's key (HTTP ...)" | The key is wrong, expired, or has not the rights | Make a new key with the [rights needed](reference.md#dns-providers), type it on **Certificates > DNS Account**, then **Test** |
| "PROVIDER: this account holds no zone for NAME" | The domain is in another account of the provider. With Infomaniak, a key without the rights says this too | Correct the **Domains** of the account, or its key |
| "PROVIDER cannot be reached (...)" | This server has no access to the provider over HTTPS | Open the [ports](reference.md#network) |
| "SERVER refuses the key (...)", "SERVER does not answer (...)", "SERVER refuses the update of ZONE (...)" | Your own DNS server (RFC 2136): the TSIG key, its address or a firewall, or its rules for updates | Correct the account, or allow the key to change the zone's TXT records on that server. Then **Test Renewal** on the certificate's page: the account's own **Test** does not try the key |
| "RECORD has not reached all the name servers of its zone after 15 minutes" | The provider is slow | Raise **DNS Propagation** on **System > Let's Encrypt Settings**, 3600 seconds at most |
| "The record RECORD could not be removed (...): remove it by hand if you wish" | The provider refused. The record does no harm | Nothing, or remove it at the provider |

## The trust stores

| What you see | Why | What to do |
|---|---|---|
| "Lacks ..." on **Certificates > Trusted Authorities** | The trust store does not have an authority that a certificate needs | **Update Trust Stores** |
| An error in the **State** column | The store could not be read or changed: the text says why | Correct the cause, then **Read Again** |
| "NAME is still in use: it is not removed" | The authority is marked "Remove", and a certificate needs it | Choose another **Issuer** for that certificate first |
| "This is one of Cisco's own authorities: phones and servers need it, Cisco CLM never removes it. ..." | It cannot be marked "Remove" | Nothing |
| An Expressway raises the alarm 25031, "FQDN in PTR record ... does not match SAN entries" | An intermediate authority is often missing in its trusted CAs; the alarm does not say it | **Update Trust Stores** |

## Meeting Server

| What you see | Why | What to do |
|---|---|---|
| "this Meeting Server is part of a database cluster: its certificates must be changed on all its nodes together, by hand" | Cisco CLM does not renew the certificates of a cluster | Renew them by hand, and uncheck **Renew Automatically** |
| "SERVICE has no key and certificate set ..." | Cisco CLM renews a certificate the service has, and does not make the first one | Set a first key and certificate for this service by hand, or take the service out of **Services** |
| "its services use both FILEa.key and FILEb.key: give them the same certificate by hand once, then renew again" | The two sets of files are in use, none is free | Do what it says |
| "SERVICE was not reconfigured, and is enabled again: ..." | The service refused the new certificate, and works with the old one | Read the text, correct, then **Renew Now** |
| "... may be DOWN on HOST: enable it by hand", "it is DOWN on HOST, enable it by hand" | The service was stopped for the change and did not start again | At once, on the MMP's command line: `SERVICE enable`, for example `webbridge3 enable` |

## The emails

| What you see | Why | What to do |
|---|---|---|
| No email | **Send an Email** is "Never", nothing needed a look, or the run was interrupted | Choose "After every run" to receive one each day |
| "No email sent: HOST refuses the account ... or its password" | The mail account | Type its password again on **System > Email Notifications**, then **Send a Test Message** |
| "No email sent: HOST did not take the message (...)" | The port, the encryption, the mail server's certificate or its rules; the text says which | **Mail Server** must be the name written in its certificate. 587 goes with STARTTLS, 465 with TLS, 25 with None |
| "Set and save the recipients, the sender and the mail server first." | The test uses the settings saved | Fill them in, **Save**, then test again |

## Installation and upgrade

These messages are in the "Installation Log" of the page "Installation Status". `error:` says what stopped the
installation, `WARNING:` what is still to be done.

| What you see | Why | What to do |
|---|---|---|
| "... needs cisco-apps level 8: upgrade Cisco Apps first.", "install or upgrade cisco-apps (level 8) first" | Cisco Apps is missing, or too old. Nothing was changed | [Upgrade Cisco Apps](https://github.com/darkponay/cisco-apps/blob/main/docs/setup.md#upgrade), then install Cisco CLM again |
| "Cisco CLM is installed for ... (web.admin_base_url in ...), not ...: to move it, edit web.admin_base_url there first" | The installer was run by hand with another `--host` | Leave `--host` out. To change the name: [Configuration file](reference.md#configuration-file) |
| An error of `pip` | The server cannot download the Python libraries from PyPI | Let it reach `pypi.org` and `files.pythonhosted.org`, port 443, then install again |
| "Cisco CLM did not start (above: its last log lines; systemctl status cisco-clm)" | The service stops by itself. The lines above this message say why | [The service does not start](#the-service-does-not-start) |
| "Apache refused Cisco CLM's snippets (above): they were taken back, apache2 was not restarted" | Apache does not accept its configuration with Cisco CLM's two files. The other applications go on | The lines above this message name the file and the line. A file of your own in the same folder, such as `local.conf`, may be the cause: correct it, then install again |
| "Apache refuses its configuration (above; not Cisco CLM's snippets: unchanged): apache2 was not restarted" | Another file of Apache is wrong | `apache2ctl configtest` names it. Correct it, then install again |
| "... a ServerAlias of theirs must name ..." | The server's name in Cisco Apps is not the one of `web.admin_base_url` | If the server changed its name, correct `web.admin_base_url` in `/etc/cisco-clm/config.toml`, then install again |
| "cisco-apps-update failed (above)" | Cisco Apps could not add Cisco CLM to the login and the menu | Correct what the lines above it say, then run `cisco-apps-update` |
| "the shared login does not answer Cisco CLM (above): systemctl status cisco-apps" | It is installed, but Cisco Apps' service is stopped, or does not know Cisco CLM yet | `systemctl status cisco-apps`, then `cisco-apps-update`, then the first checks above |

Refusals of a link, "Interrupted", the way back to the previous version:
[Cisco Apps](https://github.com/darkponay/cisco-apps/blob/main/docs/troubleshoot.md#installation-and-upgrade).

## Logs

```bash
journalctl -u cisco-clm -f              # as it comes
journalctl -u cisco-clm --since today   # today's
journalctl -u cisco-clm --since today | grep -w "run 12"   # one run: its number is in the address of its page
journalctl -t cisco-apps-install        # the installations and upgrades: who asked, how each one ended
```

The log holds each line of each run, the changes made on the pages with the administrator's user ID, the logins that a
server refused, and the errors. It never holds a password or a key. The requests of the browsers are in Apache's log.

| Line | Meaning |
|---|---|
| `config page enabled at https://svc.example.net/clm` | the service started |
| `cisco-apps' settings: CUCM publisher ..., time zone ...` | the settings received from Cisco Apps |
| `run 12 started: renewal, normal, by the schedule` | the daily renewal began |
| `run 12 ended: success`, `warning` or `failure` | how it ended |
| `1 run(s) were interrupted when the service stopped` | the service stopped during a run |
| `cisco-apps trusts the certificate installed on ...` | CUCM's new certificate was given to Cisco Apps: the login goes on |
| `bjones changed the server ...`, `bjones started run 12` | who did what on the pages |
| `bjones downloaded the root key of ... (encrypted)` | a root key left the server |
| `no email sent for run 12: ...` | the mail server refused |
