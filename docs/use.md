# Use Cisco CLM

The pages, what you do with them, then the commands of the server. The first settings are in [Set up](setup.md#first-setup).

## The pages

Open `https://svc.example.net/clm/`, or choose "Cisco Certificate Lifecycle Manager" in **Navigation**, then **Go**. The
login is
[the one of every application of the server](https://github.com/darkponay/cisco-apps/blob/main/docs/use.md#the-login).
The pages look and work like CUCM's own administration pages, in English. Each page has its help: **Help > This Page**.

| Menu | What it is for |
|---|---|
| **System > Renewal Schedule** | when the daily renewal starts, and how long before the end |
| **System > Let's Encrypt Settings** | Let's Encrypt's agreement, account and DNS settings |
| **System > Email Notifications** | who receives an email after a run, and when |
| **Servers > Server** | the servers, their accounts and their identity |
| **Certificates > Certificate** | the certificates, their state, and their renewal |
| **Certificates > Certificate Authority** | your internal authorities |
| **Certificates > DNS Account** | the accounts that write the DNS records Let's Encrypt asks for |
| **Certificates > Trusted Authorities** | the authorities that each server trusts |
| **Runs > Run History** | what each run did |
| **Help > Contents**, **Help > This Page** | the online help, in a window of its own |
| **Help > About** | the page that opens first: the version, the certificates to look at, your previous login |

The **Status** box, at the top of each page, says what the last action did and what is wrong. On a settings page, a
click on an underlined name opens its description.

To delete several servers, certificates or DNS accounts together: check their boxes in the list, then click **Delete
Selected**.

A **run** is one piece of work: a renewal, a check, or an update of the trust stores. The daily renewal is a run
started by "Schedule". One run at a time: another one is refused until the first has ended.

Every administrator manages every server and certificate. Each change is logged with the administrator's user ID.

## See how the certificates are

To see the state of the certificates: open **Certificates > Certificate**. The list shows what the last run or check
read. The Status box counts the certificates to look at. A click on **Status** in the header of the list puts them
first.

| Status | Meaning |
|---|---|
| Valid, N days left | nothing to do |
| Valid, N days left: renewed at the next run | it is near its end: the next daily renewal does it |
| Expires in N days: its renewal is late | a renewal should have been done: look at **Runs > Run History** |
| Installed, not in service: a restart is needed | the server has the new certificate, and still presents the old one (seen for tomcat and Expressway only) |
| Expired, No certificate installed, Signed by a test authority | renew it now |
| Not readable, Last check failed | Cisco CLM could not read it, and does not renew it: the text says why |
| Not renewed (disabled) | **Renew Automatically** is not checked on its page |
| Not read yet | no run has read it: click **Check** on its page |

To read them now: click **Check All**. It reads every certificate that has **Renew Automatically**, and the trust stores
they need. It changes nothing.

What to do for each problem: [Troubleshoot](troubleshoot.md#a-certificate-is-not-valid).

## Add a server or a certificate

The steps are the ones of the first setup: [add the servers](setup.md#3-add-the-servers), then
[add the certificates](setup.md#4-add-the-certificates). Good to know:

- **Cluster of Unified CM or IM and Presence**: a multi-server certificate is added once, on the publisher. Set
  **Distribution** to "Multi-server (SAN)", and type the name of each node in **Subject Alternative Names**. Add each
  node on **Servers > Server** too, and select them in **Also Restart On**: Cisco CLM restarts services only on the
  servers it knows.
- **CallManager, TVS, CAPF and the other feature services**: their restart needs an **Application Administrator** on the
  server's page.
- **Expressway**: an Expressway restarts as a whole, which cuts its calls and registrations. The Expressways of one run
  restart together, at its end. From X15.5, an Expressway may have another certificate for the connections it opens:
  **Also as Client Certificate** keeps it the same.
- **Meeting Server**: select the **Services** that use the certificate (webadmin, callbridge, webbridge3). Their restart
  ends the meetings. The files in use are never overwritten: Cisco CLM writes others, checks them, then switches.
- **Names**: full DNS names, 100 at most. Let's Encrypt signs for names only, not for IP addresses.

## Renew a certificate now

To try without a risk: open the certificate's page and click **Test Renewal**. The server makes a request. For Let's
Encrypt, the DNS record is written, Let's Encrypt checks the names, and the record is removed. For an internal
authority, Cisco CLM checks that it can sign. Nothing is installed, and the test request is removed from the server.

To renew one certificate, whatever time it has left:

1. Open **Certificates > Certificate** and click its name.
2. Click **Renew Now**. The page says which services restart, and where.
3. Click **Renew**. The page of the run opens and follows it. The run goes on if you leave.
4. The certificate's result must be "Renewed".

To do now what the daily renewal does: click **Renew What Is Due** on **Certificates > Certificate**. The confirmation
lists what restarts for each certificate, if it is renewed.

## Choose when services restart

To choose the hour of the daily renewal:

1. Open **System > Renewal Schedule**.
2. Type a **Time of Day** when services may restart. It is in the time zone set on Cisco Apps Administration.
3. Click **Save**.

If this server is off at that time, the run of the day is not done later. The next one is the day after.

To restart the services yourself:

1. Open the certificate's page and uncheck **Put in Service**. Click **Save**.
2. After a renewal, the result in the run is "Installed, not in service", with the services to restart.
3. Restart them when you can.

Cisco CLM sees which certificate the web pages of a server use (tomcat, Expressway). After your restart, click
**Check**: the list says "Valid" again. It cannot see it for the other certificates, such as CallManager: the daily run
repeats "Installed, not in service" until the next renewal, even after your restart.

To renew nothing by itself: set **Daily Renewal** to "Disabled". The runs you start still work.

## Change a certificate

Change what you want on the certificate's page, then click **Save**. Nothing changes on the server before the next
renewal.

- **A name to add**: type it in **Subject Alternative Names**. If the certificate was issued through Cisco CLM, the next
  daily renewal renews it, with the new name. Otherwise, click **Renew Now**.
- **Another authority**: choose the **Issuer**. The next daily renewal renews the certificate with it.
- **Another delay**: type a number of days in **Renew Before the End**. Empty, the general number applies.
- **No renewal for a time**: uncheck **Renew Automatically**.

To copy a certificate issued: click **Download** in "Certificates Issued". The file holds the certificate and its chain,
never a key.

To forget a certificate: click **Delete**. The one on the server stays until it expires.

## Change a server

To change a server's password: open its page on **Servers > Server**, type the new password twice, click **Save**, then
**Test Connection**.

For another address or another account, type the password again: a saved password is never sent elsewhere.

When the server was reinstalled, or its certificate was changed without Cisco CLM, set its new identity:
[the server is not the one Cisco CLM knows](troubleshoot.md#a-server-refuses-the-login-or-is-not-recognized).

To take a server out of Cisco CLM: first delete its certificates, and uncheck it in **Also Restart On** and **Also
Trusted By** of the others. Then click **Delete** on its page. Nothing changes on the server itself.

## Use Let's Encrypt

Let's Encrypt signs for a name after it has read a record, `_acme-challenge`, in the name's domain. Cisco CLM writes
this record with a DNS account, then removes it. The servers need no access from the Internet.

To add a DNS account: see [Choose who signs](setup.md#2-choose-who-signs). The page **Certificates > DNS Account** warns
when no account writes for the name of a certificate.

To check the CAA records of your domains:

1. Open **System > Let's Encrypt Settings**.
2. Click **Check Account and CAA Records**.
3. The Status box says "The CAA records of the domains let this account issue their certificates.", or which record to
   add.

A domain's CAA records say which authorities may sign for it, and may name the accounts allowed. When you clean up a
DNS zone, keep the record shown in **CAA Record**, on this page.

To try with Let's Encrypt's test service: set **Let's Encrypt Service** to "Test (nothing is installed)" on **System >
Let's Encrypt Settings**. Every renewal then goes through the signature, and installs nothing, because nobody trusts
what this service signs. Choose "Production" again afterwards: until then, nothing is renewed with Let's Encrypt.

## Use a DNS provider that is not in the list

One record sends Let's Encrypt to a domain that another provider holds. You need one domain, any one, at a provider of
the list.

1. In the zone of the certificate's name, add a CNAME: `_acme-challenge.cucm-pub.example.net` leads to a name of the
   other domain, for example `cucm-pub.acme.example.org`.
2. On **Certificates > DNS Account**, type the **other** domain (`example.org`) in **Domains** of its account.
3. Click **Test Renewal** on the certificate's page.

The list warns that no account writes for `cucm-pub.example.net`. This is normal: it does not follow the CNAME, and the
renewal does.

## Use an internal authority

An internal authority signs for names the Internet does not know, or for certificates that last longer.

To create one: see [Choose who signs](setup.md#2-choose-who-signs). It has two certificates. The **root** lasts 30
years, and the other systems must trust it. The **issuing** one lasts 15 years, and signs the servers' certificates.

To use one you have: **Certificates > Certificate Authority**, **Add New**, "Bring in an authority made elsewhere".
Paste the root certificate, the issuing certificate and the issuing certificate's private key, in PEM format.

To choose how long its certificates last: set **Validity of Its Certificates** on its page, 825 days by default.
Apple's systems refuse more than 825.

## Take the root key off the server

The root key is needed again only to replace the issuing certificate. Do not leave it on the server:

1. Open the authority's page.
2. Type a passphrase of 12 characters at least, twice, then click **Download the Root Key**.
3. Check that the file opens with its passphrase, and keep it offline.
4. Click **Delete the Root Key**, then confirm.

An authority you brought has no root key here.

## Manage the trusted authorities

A server accepts the certificate of another one only if it knows the authority that signed it. Each renewal adds the
authorities needed, before the installation.

To see what is missing: open **Certificates > Trusted Authorities**. "Lacks ..." names the authorities that a trust
store needs and does not have.

To add what is missing now:

1. Click **Update Trust Stores**. The page lists what changes. No service restarts.
2. Click **Update**.

To add an authority to every server, a partner's for example: click **Add New**, paste its certificate, choose "Keep",
then click **Save**. The next **Update Trust Stores** or the next renewal adds it.

To delete an authority from every server: click its name, choose "Remove", click **Save**, then click **Update Trust
Stores**. An authority that a certificate still needs stays. Cisco's own cannot be marked "Remove".

To leave an authority as it is on each server: click its name, then **Forget the Rule**.

## Read a run

Open **Runs > Run History** and click a run. "Results" gives one line per certificate or server. "Everything It Did"
gives each step, with its time.

| Result of the run | Meaning |
|---|---|
| Successful | everything was done |
| Successful, with warnings | everything was done, and something needs a look |
| Failed | one certificate or server failed; the others were not affected |
| Interrupted | Cisco CLM stopped during the run; the next run goes on from there |

| Result of a certificate or a server | Meaning |
|---|---|
| Renewed | the new certificate is in service |
| Installed, not in service | the new certificate waits for a restart |
| Valid | nothing to do |
| To renew | a check found that it is due |
| Test passed | the test went through |
| Updated | a trust store changed |
| Failed | the text says why |

The runs are kept a little over a year.

## Receive an email

**System > Email Notifications** sets when an email is sent after a run:

| Send an Email | When |
|---|---|
| Never | no email |
| On warnings and failures | when something needs a look |
| On changes, warnings and failures | also when a certificate was renewed or a trust store changed |
| After every run | every day: a day without an email then tells that something is wrong |

The email gives the result, the first warnings and errors, and a link to the run. An interrupted run sends none.

To try: click **Send a Test Message**, and look for the message in your mailbox. It uses the settings saved.

## Commands

Run them on the server as the user `cisco-clm`. As root, they refuse: a file of the database that belongs to root could
stop the service.

```bash
sudo -u cisco-clm cisco-clm check
```

An alias makes it shorter: `alias cisco-clm='sudo -u cisco-clm cisco-clm'`

| Command | What it does |
|---|---|
| `cisco-clm check` | tests the login (Cisco Apps) and the database; ends with 1 when the login does not answer |
| `cisco-clm certificates` | lists the certificates, their end and their state, as last read: nothing is asked of the servers. Ends with 1 when one needs a look: a monitoring system can use it |
| `cisco-clm settings` | lists every setting, its value and where it comes from. For a password: only when and by whom it was set |
| `cisco-clm serve` | the service itself: systemd runs it |

- `-c FILE`, before the command, names another configuration file, and `-v` shows more messages.
- A command ends with 2 when the configuration file or the database cannot be used. It says why.
- No command changes a setting or renews a certificate: the pages do.
