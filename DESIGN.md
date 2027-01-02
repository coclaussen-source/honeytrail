# Honeytrail design

## The question

When attackers steal data from a small business website, what do they do with it, and how fast?

Most honeypots answer "what attacks a server." Honeytrail also follows the data after it leaves. Every record is fake, and each download is marked so that when its contents show up later (in an inbox, at a login page, in a cloud provider's logs), we can tell which download it came from, who took it, and how long it took.

Inspiration: Sogen Handa's art piece *leakrash #2611* (announced November 2026) puts a deliberately weak WordPress site in front of 600 million AI-generated records to make stolen data less trustworthy. Press coverage points out that nobody can yet show the fake data reaches criminal markets. Honeytrail is built to measure that.

## Goals (decided before launch)

| # | Goal | Measured by |
|---|------|-------------|
| 1 | Watch the attacks | requests, unique IPs, time to first request, ATT&CK technique counts, top paths/usernames/passwords |
| 2 | Follow the stolen data | tracker hits by type, hours from download to first use, where it was taken vs where it was used |
| 3 | Show it holds up | email to published trap addresses vs the never-published control group |

Not a goal: "confusing attackers" or poisoning breach markets. One site can't do that, and it can't be measured. Handa's piece raises the question; Honeytrail looks at one small piece of it.

## What it looks like from outside

A WooCommerce candle shop ("Copperwick Candle Co.", fictional) on an outdated WordPress version. A real WordPress shop would show attackers:

* `wp-login.php` and `xmlrpc.php` (including `system.multicall`), user listing through the REST API and `?author=`
* a fake admin area that weak logins get into, with a customer list and an Export CSV button
* the files bots look for: `/.env`, `wp-config.php.bak` and similar, a `.sql` backup, an open `uploads/backups/` folder

There is no PHP and no database. The site is a small Flask app that answers like WordPress.

## The fake data

The data matches what a WooCommerce store holds: `wp_users` with password hashes, billing address and phone in `wp_usermeta`, and `wp_wc_customer_lookup`. Each download holds 10,000 people invented for that download, plus the 100 canary accounts below.

**Flood mode.** Fake data is only a nuisance to thieves if there's a lot of it and it can't be recognized as one list. So the list is never the same twice. A download is generated from the master secret and a random download ID: same ID, same people; new ID, all new people. The server keeps only a short hash of each address, enough to say which download it came from.

* **What it costs:** a full SQL dump is about 4.2 MB and goes out at full speed, so bots finish it in seconds. Customer files stop for the day at 3 GB (about 700 dumps, or 7 million people), which keeps a month inside AWS's free 100 GB of outbound transfer. One IP can take 20 files a day, so one bot can't use up the cap.
* **What is counted:** "fake people released" adds up what nginx logged as sent, once per download. If a download was cut off, only the people in the part that was sent count, minus 256 KB that may still have been in the server's own send buffer. A cut-off zip or gz counts as zero. "Sent" is as far as a server can see: it can't prove the thief kept the file.
* **Why 10,000:** the first version held 25,000 people, sent slowly. In its first day nobody even started one, because nothing pointed at the files. Now `robots.txt`, `debug.log`, the page source, open folders and the stolen config files all link to them. `robots.txt` also tells honest crawlers to stay out, so they shouldn't be counted as thieves.
* **What it does not claim:** real leaks hold billions of records, so this won't measurably dilute the market. The question is whether thieves use the fakes at all.

**Safety rules (each one is tested in `tests/`):**

* Every email address is on a domain this project owns, so nobody else gets mail.
* Phone numbers use 555-01XX, the block reserved for fiction.
* No SSNs or card numbers. A candle shop wouldn't have them, so including them would also give the fake away.
* City, state and ZIP are real; street number and street name are random.
* Every value comes from the master secret through HMAC, so the public code can't predict the data, and the same secret always rebuilds it.

**Known giveaways (accepted):** the shop answers to many guessable backup names, more than a real one would, and a `.rar` or `.7z` from it is a zip inside. Every customer uses one of our own email domains, and the phone block is the fiction range. Flood addresses always contain numbers, because each has to be unique across every download. The names on the fake admin's Users page don't match the export. A person who looks closely could tell. Automated tools that harvest and resell dumps don't check. We chose safety over realism here on purpose.

## Trackers

| Tracker | Where it is planted | What a hit proves | Attribution |
|---|---|---|---|
| Planted secrets | DB/SMTP/recovery passwords in `.env` and `wp-config` backups, **unique per download** | someone took a stolen config file and tried what was in it | exact download (IP, time, path) |
| Flood customers | all 10,000 new people in a download exist **only in that download** | the dump was used (email received, or account tried at login) | exact download |
| Canary passwords | 100 customers have old-style `$P$` hashes of weak passwords like `pumpkin1987` | someone **cracked** the hashes and used the result | the dataset, not one download |
| Listed accounts | customers shown on the fake admin's Users page | someone browsed the admin and tried them | the dataset |
| AWS key | one Canarytokens AWS key in `.env` / `wp-config` | the key was tried against AWS | an exact download when the same IP stole and used it; otherwise the file type |

**Control group:** 2,000 addresses are made exactly like flood addresses and never published anywhere. Spammers guess addresses on every domain, so mail to these measures background noise. A tracker email only counts as a finding if published addresses get mail clearly more often than control addresses. The dashboard shows both rates and their ratio.

**Backfill:** the first decoy key had no webhook, so its uses on December 22, 2026 reached only email. They were copied by hand from the Canarytokens alerts into a separate file (`backfill/`), not into the raw log. Canarytokens keeps 50 alerts and the list was full, so those counts are minimums.

**Reuse window:** the same IP asking for the same kind of file within an hour gets the same download back, so one scanner hammering `/.env` doesn't create thousands of tracker sets.

## Attacker input handling

* Nothing an attacker sends is executed, saved or fetched. Uploads are hashed (SHA-256) and thrown away; `pingback.ping` targets are logged and never contacted.
* XML is parsed with `defusedxml` (no entity expansion, no external entities).
* Every reflected value goes through Jinja autoescaping. Redirects are same-site only.
* Log fields are cut to a fixed length and stripped of control characters.
* **Passwords:** credential-stuffing bots replay real people's leaked passwords. A password is stored in plain text only if it is on a common-password list or one we planted. Everything else is stored only as a keyed hash (enough to count repeats).
* The public dashboard builds the page with `textContent` only and has a strict Content Security Policy. A test fails the build if `innerHTML` or similar appears.

## Containment (why this can't be used to attack anyone)

Defense in depth, from outside in:

1. **Security group:** only 22/80/443 in, only 443 out. Port 22 is redirected to the fake SSH server; the real sshd is disabled and admin access goes through SSM Session Manager.
2. **IMDSv2 required, hop limit 1:** a request forged through the app can't reach the instance role's keys.
3. **systemd sandbox:** the app process may only use Unix sockets (`RestrictAddressFamilies=AF_UNIX`), so it cannot open an internet connection at all. It also runs with a read-only filesystem except its log and state folders, no capabilities, and a memory cap.
4. **nftables:** a second, independent block on any outbound connection by the app, nginx and Cowrie users. So when a bot runs `wget http://…/miner` in the fake shell, the download fails: we record the URL but never fetch malware and never let the box be used.
4a. **Cowrie (fake SSH):** its own sandboxed systemd unit, port forwarding off, a 10 MB upload cap, uploads deleted after 7 days. Cowrie's own logs are off (they hold plain-text passwords) and its console output goes to `/dev/null`; a custom output plugin writes hashed events instead. It holds only a key derived for password hashing, not the master secret. Its customer lists are made ahead of time by the stats job, one per visitor per hour, up to 300 MB a day; a list counts only for the part the visitor's own SSH client confirmed.
5. **Least-privilege role:** the server can write only its own log groups, the archive bucket and `stats/`, read only `mail-events/` and its own SSM parameters.
6. **Separate AWS account,** $20 budget alarm, nginx rate limits, and a daily 3 GB limit on customer files to cap data-transfer cost.

## Data pipeline

```
attacker -> Cowrie (22) -> ssh.jsonl -> CloudWatch Logs + build_stats.py
attacker -> nginx (80/443) -> gunicorn/Flask -> events.jsonl -> CloudWatch Logs (90 days) -> metric filters -> alarms -> email
                                             \-> state.sqlite3 (what each download contained)
trap email -> SES (MX) -> S3 raw mail + Lambda -> mail-events/*.json
every 10 min: build_stats.py (logs + state + mail + GeoLite2) -> stats.json -> S3 (private)
every 15 min (GitHub often runs it later): GitHub Actions (OIDC, no stored keys) -> fetch stats.json -> GitHub Pages dashboard
daily: rotated logs + SHA-256 -> S3 bucket with Object Lock (write-once, 90 days)
```

Raw logs are archived write-once so the published numbers can be checked against data that couldn't have been edited afterward.

## Publication rules

* The owner's own visits, listed in the private setting `/honeytrail/ignore_ips`, are left out of every number.
* IP addresses are never shown on the dashboard, only country, city (rounded to about 10 km) and network owner.
* A path, SSH command, download host or campaign appears only once 3 different IPs did it; a username or password only once 5 did.
* URLs and IPs inside attacker commands are defanged (`hxxp://`, `1.2.3[.]4`) so the page never links to malware.
* AbuseIPDB results are published only as totals (share already reported, network types), never per IP. Lookups are cached for a week and capped under the free plan's daily limit.
* `stats/report_abuse.py` reports the clearest attackers to AbuseIPDB, where the IP becomes public. Fixed rules, no model: the IP used a planted password or key; or it took a file and hunted for at least 5 secret files or security holes; or it guessed its way into the fake SSH server and typed a command with a clear goal. Research scanners, search engines, whitelisted IPs, Tor exits, phone networks and big VPNs are left out, and so are home connections that only used a stolen key, because those are probably hijacked. At most one report per IP per day. Comments use fixed wording and never name the shop, the server or the bait. `--retract IP` takes our reports back.
* ATT&CK labels are written as best-effort; the mapping rules are in `honeytrail/attack.py`.

## Limitations (stated up front)

* **Attribution:** IPs mostly belong to VPNs, proxies and rented servers. Results describe behavior, not people.
* **Fingerprinting:** a careful human, or a tool that compares two downloads, can spot this as a honeypot. That's a ceiling on how sophisticated our attackers will look, so they will skew toward automated bots.
* **Null results are likely:** in a few weeks, stolen data may never be used. The attack data stands on its own, and "no use within N days" is itself a result.
* **Email:** some providers use catch-all checks and greylisting; some spam never arrives. Both groups are affected equally, which is why the control group exists.
* **Scale:** one IP address for a few weeks. Nothing here generalizes to "the internet."
