# Cisco CLM

**Cisco Certificate Lifecycle Manager**: Cisco CLM renews the certificates of Cisco Unified Communications servers and
puts them in service.

Not a Cisco product.

## What it is for

Each Cisco Unified Communications server has certificates, and each certificate has an end. The ones of a public
authority end soon: Let's Encrypt's last 90 days. Renewing them by hand, server by server, takes hours. One forgotten
certificate stops logins, phones or calls with other companies.

Cisco CLM does this work every day, for Unified CM, IM and Presence Service, Unity Connection, Expressway and
Cisco Meeting Server. It is for the administrator of these servers.

## What it does

- **Certificates are renewed before their end**, every day at the time you choose. The server makes the new key and the
  certificate request, an authority signs, and Cisco CLM installs the certificate.
- **The new certificate is put in service.** Cisco CLM restarts the services that use it, then checks the result on
  the server.
- **You choose who signs**: Let's Encrypt, checked through your DNS provider, or an internal certificate authority that
  Cisco CLM creates or that you bring.
- **The other servers trust the new certificate.** Cisco CLM adds its authority to their trust stores first.
- **You can try without risk.** "Check" only reads. "Test Renewal" goes through a renewal and installs nothing.
- **You see what was done.** Each run is kept, line by line, and an email can tell you what failed.
- **It stops before it does harm**: when a server is not the one it knows, when a password is refused, when the DNS
  records of a domain forbid the certificate, or when a certificate cannot be read.

## What it does not do

- It never takes a private key out of a server.
- It never sends a password to a server it does not recognize. There is no "do not verify" option.
- It never deletes an authority from a trust store unless you marked it "Remove". Cisco's own can never be marked.
- It does not renew the certificates of phones (LSC) and of Webex devices, nor the servers' IPsec certificates.
- It does not renew the certificates of a Meeting Server that is part of a database cluster.
- It has no pages to start and stop services, and no users or roles of its own: every administrator manages everything.
- It does not write to every DNS provider: Route 53, Azure and GoDaddy, for example, are not included. One record is
  enough to [use a domain of another provider](docs/use.md#use-a-dns-provider-that-is-not-in-the-list).

## How it works

```
administrator's browser ── HTTPS ── Apache ── Cisco CLM ── Cisco Apps (login, time zone) ── CUCM publisher
                                                  │
                      ┌───────────────────────────┼───────────────────────────┐
                      ▼                           ▼                           ▼
           Unified CM, IM&P, Unity         Expressway-C, -E          Cisco Meeting Server
           (HTTPS API, SSH)                (HTTPS API)               (MMP: SSH, SFTP)

           signed by: Let's Encrypt (through your DNS provider) or an internal authority
```

Cisco CLM connects to the servers with their own administrator accounts. The servers never connect to Cisco CLM, and
they need no access to the Internet for it. Everything is set on its pages, which look and work like CUCM's own
administration pages, and is kept in a database.

It is installed by [Cisco Apps](https://github.com/darkponay/cisco-apps), next to the other applications of the same
server, and shares their login page and their menu.

## Documentation

| You want to | Read |
|---|---|
| install it, make its first settings, upgrade it, remove it | [Set up](docs/setup.md) |
| work with its pages and its commands | [Use](docs/use.md) |
| find what is wrong, and correct it | [Troubleshoot](docs/troubleshoot.md) |
| look up a setting, a file, a port, what the installer does | [Reference](docs/reference.md) |
| work on its code | [Develop](docs/develop.md) |

The pages have their own help: **Help > Contents**, and **Help > This Page**.

## Status

> Cisco CLM 0.3.0. The connections to real servers of each product, and the reading of their certificates, work. "Test
> Renewal" passed on a real Unity Connection, with Let's Encrypt's test service. No certificate has been
> installed on a real server yet: begin with a test server, and read
> [what was not tested](docs/develop.md#not-tested).
