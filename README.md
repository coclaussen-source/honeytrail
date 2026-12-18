# Honeytrail

**A fake small-business WordPress shop on AWS that looks easy to hack. Every customer record on it is fake, and every one carries a tracker. Honeytrail logs who attacks it, then follows the stolen data to see whether, where and how fast it gets used.**

Most honeypots stop at "who attacked us." Honeytrail keeps watching after the data leaves:

- **Every download is unique.** Each one gets its own planted passwords and 25 customers that exist only in that copy. When one of them shows up later, it points back to the exact request that took it: IP, time and file.
- **There's a control group.** 2,000 trap email addresses are made the same way but never published. Spam to those measures background noise, so mail to published addresses only counts as a finding if it lands clearly more often.
- **Cracking is detected.** 100 customers have old WordPress hashes of weak passwords. If one of those passwords is later used, someone cracked the stolen database.

Inspired by Sogen Handa's art piece *leakrash #2611*, a weak WordPress site seeded with 600 million fake records to make stolen data worth less. Nobody has shown yet whether fake data like that actually gets used. Honeytrail is built to measure it.

> Live dashboard: `https://coclaussen-source.github.io/honeytrail/` (shows demo data until the honeypot is running)

## How it works

```mermaid
flowchart LR
  A[Attackers and bots] -->|80/443| N[nginx]
  N -->|Unix socket| F[Fake WordPress<br/>Flask, no PHP, no DB]
  F --> L[events.jsonl]
  F --> S[(state.sqlite3<br/>what each download held)]
  L --> CW[CloudWatch Logs<br/>metric filters, alarms]
  CW --> SNS[Email alerts]
  L --> AR[(S3 Object Lock<br/>write-once archive)]
  M[Spam to trap domain] --> SES[SES inbound] --> LM[Lambda] --> MS[(S3 mail-events)]
  L & S & MS --> B[build_stats.py<br/>every 10 min] --> ST[(stats.json, private S3)]
  ST -->|GitHub Actions, OIDC| P[GitHub Pages dashboard]
```

## What attackers find

| Bait | What happens |
|---|---|
| `wp-login.php`, `xmlrpc.php` (incl. `system.multicall`) | every attempt logged; two weak logins get into a fake admin area |
| Fake admin, *Customers > Export CSV* | 20,000 fake customers, with per-download markers |
| `/.env`, `wp-config.php.bak` and similar | config files with planted passwords unique to that download, plus an optional Canarytokens AWS key |
| `/backup.sql`, open `uploads/backups/` folder | a mysqldump of `wp_users`, `wp_usermeta` and `wp_wc_customer_lookup` |
| Plugin upload, theme editor | uploads hashed (SHA-256) and thrown away; "installation failed" |
| REST user listing, `?author=1`, `readme.html`, feed | real-looking WordPress fingerprints |

## Safety

- **No real person's data.** Every email is on a domain this project owns, phones use 555-01XX (the fiction block), and there are no SSNs or card numbers. All of it is generated from a secret with HMAC.
- **Nothing to take over.** There's no PHP or database. Attacker input is never executed, saved or fetched. XML goes through `defusedxml`, and output is autoescaped.
- **Can't attack others.** The app process can only use Unix sockets (systemd `RestrictAddressFamilies`), nftables blocks its outbound traffic, the security group allows only 443 out, IMDSv2 is required, and the IAM role is least-privilege. There's no SSH; access is through SSM Session Manager.
- **Respects the people whose passwords bots replay.** A password is stored in plain text only if it's common or planted. Everything else is kept as a keyed hash.
- **Public stats show no IPs.** A path appears only after 3 different IPs requested it, and a username or password only after 5.

Details and limitations are in [DESIGN.md](DESIGN.md). Every safety claim above has a test in [`tests/`](tests/test_honeytrail.py).

## Repo layout

```
honeytrail/       fake WordPress app, data generator, trackers, ATT&CK tagging
stats/            build_stats.py (public stats), make_demo.py (labeled demo data)
dashboard/        static GitHub Pages dashboard (no innerHTML, strict CSP)
infra/            CloudFormation: VPC, EC2, IAM, CloudWatch, SES, Lambda, S3, budget, GitHub OIDC
deploy/           bootstrap, systemd sandbox, nginx, nftables, CloudWatch agent, log archive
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

See [docs/SETUP.md](docs/SETUP.md). It takes about 90 minutes, and every command runs in AWS CloudShell. It costs about $10–15 a year for the trap domain, $0 on AWS while new-account credits last, and about $8–12 a month after that. A $20 budget alarm is built in.

## Results

*Running soon. Planned measurements: time until first request, top attack techniques, how many downloads happened and from where, and whether any stolen data was used (with hours from download to use) compared against the control group.*

## License

MIT
