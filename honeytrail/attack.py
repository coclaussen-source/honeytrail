"""Tag each request with MITRE ATT&CK techniques.

The mapping is a judgment call, kept deliberately simple and written down here
so anyone can check it. Routes add their own tags too (a login attempt is
T1110, a successful fake login is T1078, and so on).
"""
import re
from urllib.parse import unquote

TECHNIQUES = {
    "T1595.002": "Active Scanning: Vulnerability Scanning",
    "T1589": "Gather Victim Identity Information (user enumeration)",
    "T1110": "Brute Force",
    "T1190": "Exploit Public-Facing Application",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1213": "Data from Information Repositories",
    "T1078": "Valid Accounts",
    "T1505.003": "Server Software Component: Web Shell",
}

SCANNER_UA = re.compile(
    r"wpscan|nikto|nuclei|sqlmap|zgrab|masscan|nmap|gobuster|dirbuster|feroxbuster|ffuf|"
    r"wfuzz|acunetix|nessus|openvas|httpx|fuzz|scan|python-requests|go-http-client|curl/|wget/|"
    r"libwww-perl|okhttp|aiohttp|l9explore|l9tcpid|censys|shodan|expanse|zmap", re.I)
SQLI = re.compile(
    r"union(\s|\+|/\*.*?\*/)+(all(\s|\+)+)?select|'\s*(or|and)\s*'?\d|\bsleep\s*\(\s*\d|benchmark\s*\(|"
    r"information_schema|extractvalue\s*\(|updatexml\s*\(|waitfor\s+delay|\bselect\b.+\bfrom\b", re.I)
RCE = re.compile(
    r"\$\{jndi:|;\s*(wget|curl|bash|sh|nc|python|perl)\b|\|\s*(wget|curl|sh|bash)\b|\$\(|`[^`]+`|/bin/(ba)?sh|"
    r"\b(system|passthru|shell_exec|proc_open|popen|assert|eval)\s*\(|base64_decode\s*\(|"
    r"allow_url_include|auto_prepend_file|php://(input|filter)|data://|expect://|<\?php", re.I)
TRAVERSAL = re.compile(r"\.\./|\.\.\\|%2e%2e|/etc/passwd|/proc/self|win\.ini|boot\.ini", re.I)
WEBSHELL_PATH = re.compile(
    r"/(wso|c99|r57|alfa|alfa-rex|shell|cmd|up|upl|uploader|wp-shell|marijuana|mini|bypass|"
    r"xleet|leaf|gel4y|fm|filemanager|small|x|xx|xxx|1|0|about|radio|admin-header|wp-ajax)\d*\.php", re.I)
SECRET_FILES = re.compile(
    r"/\.env(\.|$)|/wp-config\.(php\.(bak|old|save|orig|swp|txt|1)|php~|bak|old|txt)|/\.git/(config|HEAD)|"
    r"/\.aws/credentials|/config\.json|/\.vscode/sftp\.json|/sftp-config\.json|/\.ftpconfig|/phpinfo\.php", re.I)
PROBE_PATHS = re.compile(
    r"/wp-content/plugins/[^/]+/(readme\.txt|changelog\.txt)|/vendor/phpunit|/eval-stdin\.php|/cgi-bin/|"
    r"/wp-includes/wlwmanifest\.xml|/license\.txt|/readme\.html|/actuator|/server-status|/\.well-known/security\.txt",
    re.I)
ENUM = re.compile(r"/wp-json/wp/v2/users|[?&]author=\d|/author/|rest_route=/wp/v2/users", re.I)


def classify(path: str, query: str, ua: str, body_preview: str = "") -> list[str]:
    text = unquote(unquote(f"{path}?{query}")) + " " + (body_preview or "")
    tags = []
    if ua and SCANNER_UA.search(ua) or PROBE_PATHS.search(path):
        tags.append("T1595.002")
    if ENUM.search(f"{path}?{query}"):
        tags.append("T1589")
    if SQLI.search(text) or RCE.search(text) or TRAVERSAL.search(text):
        tags.append("T1190")
    if SECRET_FILES.search(path):
        tags.append("T1552.001")
    if WEBSHELL_PATH.search(path):
        tags.append("T1505.003")
    return tags
