# Honeytrail

**A fake small-business WordPress shop on AWS that looks easy to hack. Every thief who takes the customer list leaves with up to 10,000 brand-new fake people. Honeytrail floods them with fakes, then follows the stolen data to see whether, where and how fast it gets used.**

Most honeypots stop at "who attacked us." Honeytrail keeps watching after the data leaves:

- **Flood mode.** No two thieves get the same list. Each download is 10,000 people invented for that download alone, so ten thieves leave with 100,000 different fakes. If a download is cut off, the dashboard counts only the people in the part that was sent.
- **Every fake person is a tracker.** Because they exist in one download only, an email to any of them, or a login with their address, points back to the exact request that took it: IP, time and file. Config files carry their own unique planted passwords.
- **There's a control group.** 2,000 trap email addresses are made the same way but never published. Spam to those measures background noise, so mail to published addresses only counts as a finding if it lands clearly more often.
- **Cracking is detected.** 100 customers have old WordPress hashes of weak passwords. If one of those passwords is later used, someone cracked the stolen database.
- **Web and SSH are linked.** Port 22 runs a fake Linux shell (Cowrie). If a password planted in a stolen web download is later tried over SSH, that's flagged and traced back to the download.
- **Campaigns, not just IPs.** IPs that run the exact same steps are grouped into campaigns, and visiting IPs are checked against AbuseIPDB to see how many nobody had reported.

Inspired by Sogen Handa's art piece *leakrash #2611*, a weak WordPress site seeded with 600 million fake records to make stolen data worth less. Nobody has shown yet whether fake data like that actually gets used. Honeytrail is built to measure it.

> Live dashboard: `https://coclaussen-source.github.io/honeytrail/` (live since December 22, 2026)

## How it works

```mermaid
flowchart LR
  A[Attackers and bots] -->|80/443| N[nginx]
  A -->|22| C[Cowrie fake SSH<br/>hashed-password plugin] --> SL[ssh.jsonl]
  N -->|Unix socket| F[Fake WordPress<br/>Flask, no PHP, no DB]
  F --> L[events.jsonl]
  F --> S[(state.sqlite3<br/>what each download held)]
  L --> CW[CloudWatch Logs<br/>metric filters, alarms]
  CW --> SNS[Email alerts]
  L --> AR[(S3 Object Lock<br/>write-once archive)]
  M[Spam to trap domain] --> SES[SES inbound] --> LM[Lambda] --> MS[(S3 mail-events)]
  L & SL & S & MS --> B[build_stats.py<br/>every 10 min<br/>+ campaigns, AbuseIPDB] --> ST[(stats.json, private S3)]
  ST --> W[Weekly email report]
  ST -->|GitHub Actions, OIDC| P[GitHub Pages dashboard]
```

## What attackers find

| Bait | What happens |
|---|---|
| `wp-login.php`, `xmlrpc.php` (incl. `system.multicall`) | every attempt logged; the usernames the shop gives away, with the passwords bots try most, get into a fake admin area |
| Fake admin, *Customers > Export CSV* | 10,000 new fake people per download |
| `/customers.csv`, `/orders.csv`, `/newsletter.csv`, open folders like `uploads/wc-exports/` and `/exports/`, with links planted in `robots.txt`, `debug.log`, the page source and the stolen config files | more ways to take the same flood: customer, order and mailing lists |
| `/.env`, `wp-config.php.bak` and similar | config files with planted passwords unique to that download, plus an optional Canarytokens AWS key |
| `/backup.sql`, `/wp-snapshots/database.sql`, `/dump.zip`, `/site.tar.gz` and similar, any other believable name in any folder, open `uploads/backups/` and backup plugin folders | a mysqldump of `wp_users`, `wp_usermeta` and `wp_wc_customer_lookup` |
| Plugin upload, theme editor | uploads hashed (SHA-256) and thrown away; "installation failed" |
| `/wp-json/wc/v3/customers`, listed in `/wp-json/` | the shop's customer API, left open: the same flood as JSON |
| `customers.csv` in the fake SSH server's home folders and backups | 10,000 new fake people per visitor per hour, by `cat`, `scp` or `sftp` |
| REST user listing, `?author=1`, `readme.html`, feed | real-looking WordPress fingerprints |
| SSH on port 22 | Cowrie fake shell; `root` gets in after the most obvious guesses fail. Commands are tagged with ATT&CK, downloads are blocked by the firewall, uploaded files are hashed and deleted after 7 days |

## Safety

- **Never collects shoppers' details.** The cart works, but checkout is switched off: there is no form for a name, address or card anywhere in the shop.
- **No real person's data.** Every email is on a domain this project owns, phones use 555-01XX (the fiction block), and there are no SSNs or card numbers. All of it is generated from a secret with HMAC.
- **Nothing to take over.** There's no PHP or database. Attacker input is never executed, saved or fetched. XML goes through `defusedxml`, and output is autoescaped.
- **Can't attack others.** The app process can only use Unix sockets (systemd `RestrictAddressFamilies`), nftables blocks outbound traffic from the web app, nginx and the fake SSH server, port forwarding is off in Cowrie, the security group allows only 443 out, IMDSv2 is required, and the IAM role is least-privilege. The real sshd is disabled; admin access is through SSM Session Manager.
- **Respects the people whose passwords bots replay.** A password is stored in plain text only if it's common or planted. Everything else is kept as a keyed hash. Cowrie's own logs (which store every password in plain text) are switched off and replaced by a plugin that hashes them; Cowrie gets only a password-hashing key, not the master secret.
- **Public stats show no IPs.** A path, SSH command or campaign appears only after 3 different IPs did it, and a username or password only after 5. URLs and IPs inside commands are defanged (`hxxp`, `[.]`).

Details and limitations are in [DESIGN.md](DESIGN.md). Every safety claim above has a test in [`tests/`](tests/test_honeytrail.py).

## Repo layout

```
honeytrail/       fake WordPress app, data generator, trackers, ATT&CK tagging, Cowrie output plugin
stats/            build_stats.py (public stats, campaigns), reputation.py (AbuseIPDB lookups), report_abuse.py (AbuseIPDB reports), weekly_report.py, make_demo.py
dashboard/        static GitHub Pages dashboard (no innerHTML, strict CSP)
infra/            CloudFormation: VPC, EC2, IAM, CloudWatch, SES, Lambda, S3, budget, GitHub OIDC
deploy/           bootstrap, systemd sandbox, nginx, nftables, Cowrie config, CloudWatch agent, log archive
detections/sigma/ detection rules written from what the honeypot sees
tests/            safety, privacy, tracker and realism tests
```

## Run it locally

```bash
pip install -r requirements-dev.txt
pytest -q
python -m honeytrail.app                 # http://127.0.0.1:8080
python stats/build_stats.py && cp var/stats.json dashboard/
cd dashboard && python -m http.server    # http://127.0.0.1:8000
```

## Deploy

See [docs/SETUP.md](docs/SETUP.md). It takes about 90 minutes, and every command runs in AWS CloudShell. It costs about $10–15 a year for the trap domain (the shop can have its own domain for about the same), $0 on AWS while new-account credits last, and about $8–12 a month after that. A $20 budget alarm is built in.

## Results

*Live since December 22, 2026 and collecting data. A write-up follows after a few weeks. What it measures: time until first request, top attack techniques, how many downloads happened and from where, and whether any stolen data was used (with hours from download to use) compared against the control group.*

## License

MIT
