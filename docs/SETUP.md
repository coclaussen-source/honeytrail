# Setup guide

This takes about an hour and a half the first time. Every command runs in **AWS CloudShell** (the terminal button at the top of the AWS console), so you don't need to install anything on your PC.

## What it costs

| Item | Cost | When |
|---|---|---|
| GitHub repo, Actions, Pages | $0 | always (public repo) |
| Trap email domain | about $10–15 / year | the only thing you pay up front |
| AWS while new-account credits last | $0 | up to 6 months (credits: $100 at sign-up, up to $100 more) |
| AWS after credits | about $8–12 / month | t4g.nano ~$3, public IPv4 ~$3.65, 8 GB disk ~$0.65, logs/S3/SES/Lambda a few dollars |
| MaxMind GeoLite2, Canarytokens | $0 | free accounts |

The stack creates a **$20/month budget** that emails you at 50% spent and when the month is forecast to go over. Attack traffic is unpredictable, which is why nginx rate-limits requests and slows `.sql` downloads.

## 1. AWS account (free)

1. Use a **separate AWS account** for this project only. Turn on MFA for the root user.
2. Pick region **US East (N. Virginia) us-east-1** at the top right. Email receiving (SES) is only offered in some regions.
3. Open **CloudShell** and run `git clone https://github.com/coclaussen-source/honeytrail.git && cd honeytrail`

If a step says a service isn't available on the Free plan, you may need to switch the account to the Paid plan. New paid accounts still get the credits.

## 2. Trap email domain (~$10–15/year)

Buy one cheap `.com` or `.net` that looks like a small email provider (for example `your-trap-domain.net`). Check it isn't close to a real company's name. Use a registrar that lets you edit DNS records (Cloudflare Registrar, Porkbun, Namecheap).

## 3. Settings in SSM Parameter Store (free)

The server reads everything from here at boot. **Do this before step 4** or the server refuses to start.

```bash
# Master secret. Every fake record and tracker comes from it. Save a copy in your
# password manager: without it you can't decode trap emails if the server is lost.
aws ssm put-parameter --name /honeytrail/secret --type SecureString --value "$(openssl rand -hex 32)"
aws ssm get-parameter --name /honeytrail/secret --with-decryption --query Parameter.Value --output text

aws ssm put-parameter --name /honeytrail/trap_domains --type String --value "your-trap-domain.net"
```

Optional, but they add trackers and the map:

```bash
# Canarytokens.org -> "AWS keys" token. Paste the two values it gives you.
aws ssm put-parameter --name /honeytrail/canary_aws_key_id --type String --value "AKIA..."
aws ssm put-parameter --name /honeytrail/canary_aws_secret --type SecureString --value "..."
# After the shop has HTTPS, run `sudo python3 /opt/honeytrail/deploy/new_canary.py you@example.com` on the
# server. It gets a key whose uses show up on the dashboard. Then run deploy/update.sh.
aws ssm put-parameter --name /honeytrail/canary_webhook_token --type SecureString --value "$(openssl rand -hex 16)"

# maxmind.com -> free GeoLite2 account -> Account ID and a license key.
aws ssm put-parameter --name /honeytrail/maxmind_account_id --type String --value "123456"
aws ssm put-parameter --name /honeytrail/maxmind_license_key --type SecureString --value "..."
```

More optional settings:

```bash
# Leave your own visits out of the results (comma-separated IPs or CIDRs).
aws ssm put-parameter --name /honeytrail/ignore_ips --type String --value "<your home IP>"
# abuseipdb.com -> free account -> API key. Shows how many visiting IPs were already reported.
aws ssm put-parameter --name /honeytrail/abuseipdb_key --type SecureString --value "..."
# A made-up domain for the shop, with A records for it and www pointing at <PublicIp>.
# Setting this accepts the Let's Encrypt terms and gets an HTTPS certificate on the next deploy.
aws ssm put-parameter --name /honeytrail/shop_domain --type String --value "your-shop-domain.com"
```

## 4. Deploy the stack

```bash
aws cloudformation deploy --stack-name honeytrail --template-file infra/honeytrail.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides AlertEmail=you@example.com TrapDomain=your-trap-domain.net
aws cloudformation describe-stacks --stack-name honeytrail --query "Stacks[0].Outputs" --output table
```

Set `CreateGitHubOIDCProvider=false` if the account already has the GitHub OIDC provider. Then **confirm the email** from AWS Notifications so alarms reach you.

## 5. Point the trap domain at SES

1. In the **SES console > Identities > your domain**, copy the three DKIM CNAME records into your registrar's DNS. The domain shows *Verified* within an hour.
2. Add an **MX** record: `10 inbound-smtp.us-east-1.amazonaws.com` (also in the stack outputs).
3. Turn on the receiving rules: `aws ses set-active-receipt-rule-set --rule-set-name honeytrail`
4. Test it: send an email from your own inbox to `anything@your-trap-domain.net`. Within a minute, `aws s3 ls s3://<DataBucketName>/mail-events/` shows a new file.

## 6. Go live

```bash
aws ssm put-parameter --name /honeytrail/site_url --type String --value "http://<PublicIp>"
aws ssm put-parameter --name /honeytrail/launch_at --type String --value "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
aws ssm send-command --instance-ids <InstanceId> --document-name AWS-RunShellScript \
  --parameters 'commands=["/opt/honeytrail/deploy/update.sh"]'
```

Open `http://<PublicIp>/` and you should see the candle shop. To watch live: **EC2 > Instances > honeytrail > Connect > Session Manager**, then `sudo tail -f /var/log/honeytrail/events.jsonl`.

## 7. GitHub dashboard

1. Repo **Settings > Pages > Source: GitHub Actions**.
2. Repo **Settings > Secrets and variables > Actions > Variables**: add `AWS_ROLE_ARN`, `DATA_BUCKET`, `INSTANCE_ID` (from the stack outputs) and `AWS_REGION` = `us-east-1`.
3. **Actions > Dashboard > Run workflow.** After that it is scheduled every 15 minutes (GitHub often runs it every 30-60), and every push to `main` that passes CI deploys to the server.

## 8. Run it, then write it up

Run it 2–4 weeks. Useful CloudWatch Logs Insights queries (log group `/honeytrail/events`):

```
filter event = "tracker_hit" | sort @timestamp desc
filter event = "login_attempt" | stats count() as tries, count_distinct(ip) as ips by username | sort tries desc | limit 20
filter event = "http_request" | stats count() by bin(1h)
filter event = "loot_issued" | stats count() by kind, new_dump
```

## Shutting it down

```bash
aws cloudformation delete-stack --stack-name honeytrail
```

The two S3 buckets are kept on purpose: the archive has write-once logs locked for 90 days. They cost pennies. Empty and delete them once you're done with the results. Cancel the domain's auto-renew if you won't reuse it.
