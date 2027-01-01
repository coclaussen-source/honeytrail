"""Work out what intruders were trying to do, in plain words.

Only the fixed labels below and AWS action names listed below are ever
published. Attacker text (commands, user agents, unknown action names) is
matched against, never copied out, so a goal can be shown even when a single
IP did it. Labels are best-effort: they describe what an action is commonly
used for, not proof of a motive.
"""
import re
from collections import defaultdict

AWS_GOALS = {
    "Check whether the key works": (
        "GetCallerIdentity GetAccessKeyInfo GetSessionToken GetUser"),
    "Send email or texts": (
        "GetAccount GetSendQuota GetSendStatistics GetAccountSendingEnabled ListIdentities ListEmailIdentities "
        "VerifyEmailIdentity VerifyDomainIdentity CreateEmailIdentity PutAccountDetails SendEmail SendRawEmail "
        "ListVerifiedEmailAddresses GetIdentityVerificationAttributes GetSMSAttributes GetSMSSandboxAccountStatus Publish"),
    "Find or start servers": (
        "DescribeInstances DescribeInstanceTypes DescribeRegions DescribeImages DescribeAccountAttributes "
        "DescribeVpcs DescribeSecurityGroups DescribeKeyPairs CreateKeyPair CreateSecurityGroup RunInstances "
        "RequestSpotInstances GetServiceQuota ListServiceQuotas"),
    "Look for stored data or secrets": (
        "ListBuckets ListObjects ListObjectsV2 GetObject ListSecrets GetSecretValue GetParameter GetParameters "
        "DescribeParameters DescribeDBInstances DescribeSnapshots ListTables ListFunctions"),
    "Take over the account": (
        "ListUsers ListRoles ListAccessKeys ListAttachedUserPolicies ListUserPolicies ListGroupsForUser "
        "GetAccountSummary GetAccountAuthorizationDetails CreateUser CreateAccessKey CreateLoginProfile "
        "UpdateLoginProfile AttachUserPolicy PutUserPolicy CreateRole AttachRolePolicy"),
    "Use paid AI models": (
        "ListFoundationModels ListInferenceProfiles InvokeModel InvokeModelWithResponseStream Converse ConverseStream"),
}
# What each web request was after, in plain words. First match wins. Only these
# labels and their totals are published, never the paths behind them.
WANTED = [(label, re.compile(rx, re.I)) for label, rx in (
    ("Passwords and secret files", r"\.env|wp-config|\.git|\.aws|\.ssh|\.npmrc|\.docker|credential|secret|\.ya?ml$|"
                                   r"config[\w.-]*(\.(json|js|php|ini|bak|old|txt|xml))?$|settings\.|phpinfo|debug|_log$|\.log$"),
    ("Customer files and backups", r"\.(sql|csv|zip|gz|tgz|tar|rar|7z|bak|xlsx?|sqlite|db)$|backup|dump|export|wp-snapshots|"
                                   r"^/(old|sql|db|data|files)/?$|wp-content/uploads"),
    ("Ways to log in", r"wp-login|wp-admin|xmlrpc|login|signin|/admin|phpmyadmin|adminer|/users|author"),
    ("Looking at the shop", r"^/$|^/(shop|cart|checkout|my-account|product|feed)\b|favicon|robots\.txt|sitemap|"
                            r"\.(css|js|png|jpe?g|svg|ico|webp|woff2?)$|^/\.well-known|^/wp-json/?$"),
)]
BREAK_IN = {"T1190", "T1059.004", "T1505.003"}


def wanted(path, techniques):
    if BREAK_IN & set(techniques or ()):
        return "Known security holes"
    for label, rx in WANTED:
        if rx.search(path):
            return label
    return "Other pages and probes"


ACTION_GOAL = {a: goal for goal, names in AWS_GOALS.items() for a in names.split()}
OTHER_AWS = "Something else"
# AWS logs some Lambda actions with the API's date on the end, like
# ListFunctions20150331 or GetFunction20150331v2.
_API_DATE = re.compile(r"20\d{6}(v\d+)?$")

SSH_GOALS = [(label, re.compile(rx, re.I)) for label, rx in (
    ("Install a program", r"\bscp\s+-t\b|\b(wget|curl|tftp|ftpget)\b"),
    ("Look for Telegram accounts", r"telegramdesktop|D877F783D5D3EF8C"),
    ("Look for a modem or SMS gateway", r"ttyGSM|smsd|spool/sms|qmux|simman|/dev/modem"),
    ("Look for or run crypto miners", r"\[Mm\]iner|miner|xmrig|stratum\+"),
    ("Keep access for later", r"authorized_keys|crontab|/etc/cron|\buseradd\b|\bchpasswd\b|systemctl\s+enable"),
    ("Delete files or stop programs", r"\brm\s|\bkillall\b|\bpkill\b|\bkill\s+-9"),
    ("Check what the machine is", r"\buname\b|/proc/cpuinfo|\bifconfig\b|\$OSTYPE|\bgetprop\b|\btop\s+-|\bnproc\b|\blscpu\b|/ip cloud print"),
)]



def ssh_goals(cmd):
    return [label for label, rx in SSH_GOALS if rx.search(cmd)]


# Records written before canary_actions existed hold the details as text.
_EVENT_NAME = re.compile(r"['\"]eventName['\"]:\s*\[?\s*['\"](\w{1,64})['\"]")


def canary_actions(info):
    """AWS action names from the additional_data that Canarytokens sends."""
    if not isinstance(info, dict):
        return []
    extra = info.get("additional_info")
    for box in (info, extra if isinstance(extra, dict) else {}):
        log = box.get("aws_key_log_data")
        names = log.get("eventName") if isinstance(log, dict) else None
        if names:
            names = names if isinstance(names, list) else [names]
            return [n for n in names[:10] if isinstance(n, str) and re.fullmatch(r"\w{1,64}", n)]
    return []


def recorded_actions(event):
    """Actions on one logged key use; empty when they were never recorded."""
    if event.get("canary_actions"):
        return [str(a) for a in event["canary_actions"]]
    # The real value comes after the user agent, which the visitor controls.
    return _EVENT_NAME.findall(str(event.get("canary_info") or ""))[-1:]


class Intent:
    def __init__(self):
        self.key_ips, self.unrecorded = set(), set()
        self.aws = defaultdict(lambda: {"ips": set(), "uses": 0, "actions": set()})
        self.ssh, self.ssh_ips = defaultdict(set), set()

    def key_use(self, ip, event):
        actions = recorded_actions(event)
        if not actions:
            self.unrecorded.add(ip)
        for a in actions:
            a = _API_DATE.sub("", a)
            self.key_ips.add(ip)
            g = self.aws[ACTION_GOAL.get(a, OTHER_AWS)]
            g["ips"].add(ip)
            g["uses"] += 1
            if a in ACTION_GOAL:
                g["actions"].add(a)

    def ssh_event(self, ip, event):
        if event.get("event") == "ssh_upload":
            self.ssh_ips.add(ip)
            self.ssh["Install a program"].add(ip)
        elif event.get("event") == "ssh_command" and event.get("cmd"):
            self.ssh_ips.add(ip)
            for label, rx in SSH_GOALS:
                if rx.search(event["cmd"]):
                    self.ssh[label].add(ip)

    def goals_for(self, ip):
        return sorted(goal for goal, g in self.aws.items() if ip in g["ips"])

    def result(self):
        def biggest_first(r):
            return (-r["n"], r["label"])
        return {
            "aws_key": sorted(({"label": goal, "n": len(g["ips"]), "uses": g["uses"], "actions": sorted(g["actions"])[:6]}
                               for goal, g in self.aws.items()), key=biggest_first),
            "aws_key_ips": len(self.key_ips),
            "aws_key_ips_unrecorded": len(self.unrecorded - self.key_ips),
            "ssh": sorted(({"label": label, "n": len(ips)} for label, ips in self.ssh.items()), key=biggest_first),
            "ssh_ips": len(self.ssh_ips),
        }
