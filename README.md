# Encrypt All The Things
## Beyond A+ — The Hardened Web Stack

**Part of [PQC Ready, Part 1 — Dawnbringer.net article #1113](https://dawnbringer.net/blog/1113/PQC-Ready-Part-1)**  
Concept by **Angelique Dawnbringer**

[Live demo](https://pqc.dawnbringer.net/) · [SSL Labs report](https://www.ssllabs.com/ssltest/analyze.html?d=pqc.dawnbringer.net&latest) · [Installer](./encrypt-all-the-things.sh)

What can an A+ TLS grade tell you about the privileges of the process serving your page? That question is where this demo starts. You can inspect the public TLS endpoint, then deploy your own copy and see which accounts run Nginx and PHP, what they can write, and how they communicate.

One Bash script installs the stack on a clean server. **You need no previous PQC setup, certificates, Ansible, or separate website files.** The installer uses your distribution's packages and checks for hybrid key exchange support.

## Start with a dedicated server

| Operating system | Default PHP-FPM | Architectures |
| --- | --- | --- |
| Debian 13 | 8.4 | amd64, arm64 |
| Ubuntu 26.04 LTS | 8.5 | amd64, arm64 |

1. Use a fresh VM with systemd, Bash, sudo access and working APT repositories. Enable Universe on Ubuntu. Take a VM snapshot before deployment. The installer changes system services and expects exclusive use of Nginx and PHP-FPM.
2. Choose a hostname you control, such as `demo.example.com`. Point its A record at the server. If you publish an AAAA record, make sure IPv6 reaches the same server.
3. Allow inbound TCP 80 and 443 in the host firewall and cloud network rules. Keep SSH available for administration. Port 80 serves the certificate challenge and redirects regular traffic to HTTPS.
4. Have an email address ready for Let's Encrypt. The server needs outbound access to package repositories and the certificate authority.

> **Choose the hostname carefully.** The demo sets [HSTS](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security) for one year with `includeSubDomains`. At `demo.example.com`, this covers that host and names beneath it, such as `api.demo.example.com`. It leaves sibling names such as `www.example.com` alone. Rolling back the server does not clear policies already cached by browsers.

## Deploy over SSH

Download [encrypt-all-the-things.sh](./encrypt-all-the-things.sh) and review it locally. Replace the example SSH account and hostname with your own.

```bash
scp encrypt-all-the-things.sh ubuntu@demo.example.com:~/
ssh ubuntu@demo.example.com
```

On the server, run the guided installer and supply your hostname and email when prompted.

```bash
sudo bash encrypt-all-the-things.sh
```

Alternatively, deploy in one command. Replace both example values. The `--issue` option accepts the Let's Encrypt terms and requests missing certificates. Omitting it requires both certificate pairs to exist already.

```bash
sudo bash encrypt-all-the-things.sh deploy demo.example.com --issue admin@example.com
```

Open your HTTPS URL. The page shows the requested hostname, Stockholm time, PHP generation time and a link to test your hostname at SSL Labs. The WebP image is embedded. The browser fetches the AMP runtime from `cdn.ampproject.org`.

## What to check

Run these commands on the server after deployment.

```bash
sudo bash encrypt-all-the-things.sh verify
sudo bash encrypt-all-the-things.sh audit
sudo bash encrypt-all-the-things.sh renew-test
```

- **verify** checks service state, the PHP socket, HSTS, the rendered page, HTTP restrictions and eight local TLS handshakes. Expect HTTP 200 on the homepage, 405 for POST and 404 for an unknown route.
- **audit** shows the service identities, loaded libraries, Certbot timer and systemd exposure estimates. Look for `pqcnginx` on the Nginx master and `pqcweb` on PHP-FPM.
- **renew-test** runs a Certbot staging dry run for each certificate. The dry run does not exercise the live deployment hook.

The local tests connect directly to the origin. A public TLS report measures the endpoint reached through DNS, which may be a CDN or load balancer. Grades and systemd exposure scores can vary.

## How the stack works

| Layer | Configuration |
| --- | --- |
| Authentication | Separate RSA-4096 and ECDSA P-384 certificates |
| TLS 1.3 | AES-256-GCM with SecP384r1MLKEM1024, X25519MLKEM768 or classical P-384 |
| TLS 1.2 | ECDHE with P-384, AES-256-GCM and either certificate type |
| Nginx | HTTP/2, unprivileged master and workers, TCP binds restricted to 80 and 443 |
| PHP-FPM | Separate service account, private network, Unix socket shared through the pqc-fcgi group |
| Application | Read-only demo with GET and HEAD, a single PHP entry point and uploads disabled |
| Renewal | Certbot timer, restricted copies of active keys, reload and verification with recovery on failure |

**PQC depends on the negotiated key exchange.** A TLS 1.3 connection using either ML-KEM hybrid group gets hybrid key exchange. Classical P-384 and TLS 1.2 remain available for compatibility. Both certificate types use classical signatures. Clients without a compatible group or cipher may fail to connect.

The installer and certificate maintenance need administrative privileges. The web services run under separate accounts. The restricted PHP profile is designed for this demonstration and will prevent many ordinary applications from working.

## Maintain or roll back

Use the following commands individually from the directory containing the script.

| Command after `sudo bash encrypt-all-the-things.sh` | Purpose |
| --- | --- |
| `plan` | Show the platform and cached package candidates |
| `update-page` | Refresh a recognised demo page while preserving custom edits |
| `upgrade` | Reapply the full profile to an existing managed installation and restart services |
| `restart` | Restart the services and verify the site |
| `rollback` | Restore the latest managed configuration snapshot |
| `help` | List all commands and options |

Existing installations can keep their original `pqc-*` paths and service accounts. A fresh deployment creates them automatically. The default web root is `/srv/pqc/public`. The active Nginx configuration is `/etc/nginx/pqc-main.conf`. Read service logs with `sudo journalctl -u nginx -n 50 --no-pager`.

If deployment fails after the configuration snapshot, the installer attempts to restore the previous configuration. Rollback leaves installed packages, created accounts and issued certificates in place. Protect `/var/lib/pqc-origin` and its backups as private key material. Never commit snapshots or certificate directories to Git.

---

[Read article #1113](https://dawnbringer.net/blog/1113/PQC-Ready-Part-1) · [Project on GitHub](https://github.com/AngeliqueDawnbringer/EncryptAllTheThings-PerfectSSLLabs-PQC)
