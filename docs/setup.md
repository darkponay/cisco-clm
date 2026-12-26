# Set up CLM

The examples use `svc.example.net` for the server. Put your own name in its place.

## Before you begin

- Voice Apps is installed on the server and set up:
  https://github.com/darkponay/voice-apps, version 1.3.0 or later (its
  [Set up](https://github.com/darkponay/voice-apps/blob/main/docs/setup.md)).
- You have an administrator account on each server whose certificates you want to renew:

  | Server | Account | CLM uses it for |
  |---|---|---|
  | Unified CM, IM and Presence Service, Unity Connection | the platform administrator (the account of Cisco Unified OS Administration and of the command line) | the certificate requests, the certificates, the trust stores, the restart of services |
  | the same, only for CallManager, TVS, CAPF and the other certificates used by feature services | an application user with the role Standard CCM Super Users | the restart of these services (Cisco Unified Serviceability) |
  | Expressway | an administrator with the access level Read-write, Web access and API access | the certificate requests, the certificates, the trusted CAs, the restart |
  | Meeting Server | an administrator of the MMP | the certificate requests, the files, the services |

  An account for CLM alone on each server makes its actions visible in that server's audit log.
- You know who signs the certificates:
  - **Let's Encrypt**: you have an access key of the DNS provider that holds your domains, Cloudflare, DigitalOcean,
    Gandi, Infomaniak or OVHcloud, or a DNS server that takes signed updates (RFC 2136). For another provider, see
    [Use a DNS provider that is not in the list](use.md#use-a-dns-provider-that-is-not-in-the-list).
  - **An internal authority**: CLM can create it. Every system that connects to the servers must then trust its root
    certificate.
- The firewall lets this server reach the others: see the [ports](reference.md#network).
- Unified CM, IM and Presence Service and Unity Connection have release 14 or later. Expressway has X14.3 or later.

## Install

1. Open Voice Apps Administration, `https://svc.example.net/voice-apps/`, then **Software Upgrades > Install/Upgrade**.
2. Paste this link, then **Next**:

   `https://github.com/darkponay/voice-clm`

3. The page says what it found. Click **Install**, and wait for "Installation Status" to say "Installation successful:
   Certificate Lifecycle Manager 0.3.0 is installed and running." (with the version you install). You may leave the page
   meanwhile: the installation goes on.

The first installation restarts Apache: every application of the server is unreachable for a few seconds.

CLM is then in the **Navigation** menu, as "Certificate Lifecycle Manager". Nothing else is to be done on the server,
and nothing is asked: the host's name, the login, the administrators, the connection to CUCM and the time zone are Voice
Apps'.

The same on the server's command line, as root: `voice-apps-install https://github.com/darkponay/voice-clm`

(What the installer does: [reference](reference.md#what-the-installer-does). By hand, for development:
[develop](develop.md#install-by-hand).)

## First setup

### 1. Stop the daily renewal while you set up

The daily renewal is on from the start. Without this step, the next night, CLM renews the certificates you added that
are due, and restarts their services. A certificate signed by another authority than the one you choose is due at once.

1. Open `https://svc.example.net/`, choose "Certificate Lifecycle Manager" in **Navigation**, and log in with your CUCM
   account. The About page opens.
2. Open **System > Renewal Schedule**. Set **Daily Renewal** to "Disabled", then click **Save**. The Status box says
   "Update successful".

### 2. Choose who signs

For Let's Encrypt:

1. Open **System > Let's Encrypt Settings**. Click **Read the Agreement**, check **Subscriber Agreement Accepted**, then
   click **Save**.
2. If your internal DNS answers for the same domains as the public one, type public servers in **DNS Servers**, for
   example 9.9.9.9 and 1.1.1.1, one per line. Click **Save**.
3. Open **Certificates > DNS Account**, then **Add New**. Select the provider, then click **Next**.
4. Type a name, the provider's key and the domains, one per line. The page says which rights the key needs. Click
   **Save**.
5. Click **Test**. Each domain must be "held by this account". (With your own DNS server, this does not try the key:
   **Test Renewal** does, later.)

For an internal authority:

1. Open **Certificates > Certificate Authority**, then **Add New**. Select "Create a new authority", then click
   **Next**.
2. Type the names, then click **Save**.
3. Click **Download** in "Root Certificate Information", on its page. Install the file on every system that connects to
   the servers.
4. Keep the root key offline: see [Take the root key off the server](use.md#take-the-root-key-off-the-server).

### 3. Add the servers

Add each server by its own address: the publisher and each subscriber, each Expressway, each Meeting Server.

1. Open **Servers > Server**, then **Add New**. Select the product, then click **Next**.
2. Type the name, the address and the account's name. Leave the passwords for step 5: the buttons of steps 3 and 4 show
   the page again with the password fields empty.
3. If the server's certificate was not signed by a public authority, click **Use the Certificate Presented**. Compare
   the SHA-256 fingerprint with the server's own, as the page says. (A Meeting Server does not have this button.)
4. Click **Use the Host Key Presented**. Compare the key with the server's own, from its console. (An Expressway does
   not have this button.)
5. Type the **Password**, twice. For CallManager, TVS, CAPF and the like, also fill in **Application Administrator** and
   **Application Password**.
6. Click **Save**. In "Server Status", the "State" must be "Everything it needs is set".
7. Click **Test Connection**. Each line must say "connected". The command line of a CUCM server may take a minute or
   two. The application administrator is not tried here: its password is used at the first restart that needs it.

### 4. Add the certificates

1. Open **Certificates > Certificate**, then **Add New**. Select a certificate of one of the servers, then click
   **Next**. Add a multi-server certificate once, on the publisher.
2. Choose the **Issuer**. Check what the page proposes: the names, the services to restart, the trust stores.
3. Click **Save**, then **Check**. The run's page opens. The certificate's result must be "Valid" or "To renew":
   "Failed" comes with the reason.
4. Back on the certificate's page, **Use the Names Installed** copies the names of the certificate installed now.
   Look at them, then click **Save**.
5. Click **Test Renewal**. It installs nothing. The certificate's result must be "Test passed".

### 5. Be told of what fails

1. Open **System > Email Notifications**. Set **Send an Email** to "On warnings and failures", and fill in the
   recipients, the sender and the mail server. Click **Save**.
2. Click **Send a Test Message**, and look for the message in your mailbox.

### 6. Start the daily renewal

1. Renew a first certificate by hand, on a test server and in a quiet hour: **Renew Now** on its page. The page names
   what restarts, and asks for a confirmation.
2. When it is in service, open **System > Renewal Schedule**. Choose a **Time of Day** when services may restart, set
   **Daily Renewal** to "Enabled", then click **Save**.

## Check that it works

1. On the server, as root: `sudo -u voice-clm voice-clm check`. The "Login" line says "voice-apps answers", and the
   "Database" line ends with "OK".
2. Open **Certificates > Certificate**. Each certificate shows "Valid" and the days left.
3. The day after, open **Runs > Run History**. A renewal started by "Schedule" is there, "Successful".

If something is wrong: [Troubleshoot](troubleshoot.md).

## Upgrade

The same as the installation, with the same link: **Software Upgrades > Install/Upgrade**, or, as root on the server,
`voice-apps-install https://github.com/darkponay/voice-clm`. The page shows the version installed and the one it found.

- **What stays**: the settings, the servers, the certificates and the history of the runs, and
  `/etc/voice-clm/config.toml`.
- **What restarts**: CLM. Its pages do not answer for a few seconds, and nobody is logged out. Apache restarts only when
  CLM's Apache files changed: every application of the server is then unreachable for a few seconds.
- **What is cut**: a run in progress, and the next run would have to finish it. Look at **Runs > Run History** first,
  and wait until no run is in progress.
- **If the new version needs a newer Voice Apps**, the page says so, and nothing is changed:
  [upgrade Voice Apps](https://github.com/darkponay/voice-apps/blob/main/docs/setup.md#upgrade) first.
- **If the new version does not run**, the one before comes back by itself:
  [Backups and the way back](https://github.com/darkponay/voice-apps/blob/main/docs/reference.md#backups-and-the-way-back).

## Uninstall

On the server, as root. These commands remove only what is CLM's: first its service, then its Apache files and its place
in the menu, then its files and its user.

```bash
systemctl disable --now voice-clm                # stopped, and no longer started at boot
site=$(voice-apps-update --site)                 # the sites' folders: <site>.d/ and <site>-ssl.d/
rm -f /etc/apache2/$site.d/voice-clm.conf /etc/apache2/$site.d/voice-clm.conf.bak
rm -f /etc/apache2/$site-ssl.d/voice-clm-ssl.conf /etc/apache2/$site-ssl.d/voice-clm-ssl.conf.bak
rm -f /etc/voice-apps.d/voice-clm.toml /etc/voice-apps.d/voice-clm.toml.bak
gpasswd -d www-data voice-clm                    # Apache no longer opens CLM's socket
apache2ctl configtest && systemctl restart apache2
voice-apps-update                                # "Navigation" no longer lists CLM
cp -a /var/lib/voice-clm /root/voice-clm.saved   # only if the database may be needed again
chown -R root:root /root/voice-clm.saved         # (its user's number may be given to another user)
rm -f /etc/systemd/system/voice-clm.service /etc/systemd/system/voice-clm.service.old
rm -rf /etc/systemd/system/voice-clm.service.d   # your changes made with "systemctl edit voice-clm", if any
systemctl daemon-reload
rm -f /usr/local/bin/voice-clm
rm -rf /opt/voice-clm /etc/voice-clm /var/lib/voice-clm
rm -rf /var/backups/voice-apps/voice-clm         # Voice Apps' copy of the previous version and of its database
userdel voice-clm                                # and its group, voice-clm (www-data left it above)
```

- **The database** goes with `/var/lib/voice-clm`. It holds passwords and private keys: keep a copy as private as the
  original. Only root can read `/root`.
- If `database.path`, in `/etc/voice-clm/config.toml`, names another folder, copy or delete that database by hand.
- **What is shared stays**: Voice Apps, its Apache sites, CUCM's images, the other applications and the Debian packages.
- **The certificates** installed on the servers stay until they expire: after this, nobody renews them.
