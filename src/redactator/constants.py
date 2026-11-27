"""Shared constants: category priorities, suffix/TLD tables, allowlists.

Everything the detectors and placeholder generators need to agree on lives
here so the two stay in sync.
"""
from __future__ import annotations

# ---------------------------------------------------------------------------
# Categories
# ---------------------------------------------------------------------------
# Every redactable thing is tagged with a category string. The priority decides
# which match wins when two detectors overlap the same span (higher wins; ties
# are broken by longer span, then left-most).
CATEGORY_PRIORITY: dict[str, int] = {
    "privkey": 100,   # PEM private key block
    "jwt": 95,        # JSON Web Token
    "hash": 90,       # password / credential hashes
    "token": 88,      # bearer tokens, api keys, generic secrets
    "awskey": 86,     # AWS access key id
    "password": 85,   # cleartext password in key=value
    "client": 80,     # user-supplied client names (explicit)
    "person": 80,     # user-supplied people names (explicit)
    "term": 78,       # user-supplied extra terms (explicit) / LLM generic
    "sid": 70,        # Windows SID
    "uuid": 68,       # UUID / GUID
    "ccard": 66,      # payment card number (Luhn-valid)
    "email": 65,      # e-mail (split into username + domain spans)
    "ipv4_cidr": 60,
    "ipv6_cidr": 60,
    "ipv4": 58,
    "ipv6": 58,
    "mac": 62,      # above ipv4/ipv6 so a MAC never loses an overlap
    "phone": 64,      # telephone numbers
    "domain": 82,     # DNS domain / FQDN (ties config terms; longer FQDN wins so host labels redact)
    "netbios": 48,    # NetBIOS / short domain (DOMAIN\\user)
    "username": 48,
    "hostname": 46,   # computer / host names
    "llm": 20,        # low-confidence, LLM-confirmed
}

# Categories whose placeholder is derived from the original's structure
# (handled specially by the engine rather than a flat counter).
STRUCTURED_DOMAIN = "domain"

# ---------------------------------------------------------------------------
# Domain parsing
# ---------------------------------------------------------------------------
# Multi-label public suffixes where the registered domain is the last 3 labels.
# Small curated set - good enough for the common cases; the LLM/ config can
# backstop anything exotic.
MULTI_SUFFIXES: frozenset[str] = frozenset({
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
    "ac.uk", "gov.uk", "mod.uk", "nhs.uk", "police.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "geek.nz",
    "co.za", "org.za", "web.za", "gov.za", "ac.za",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "ad.jp",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in",
    "com.mx", "com.ar", "com.sg", "com.hk", "com.tr", "com.tw",
    "co.kr", "or.kr", "go.kr",
    "com.ua", "com.pl", "com.ru", "com.ph", "com.my", "com.vn",
    "gov.in", "res.in", "gen.in", "firm.in",
})

# Common gTLD / ccTLD set used to validate bare domain matches.
TLDS: frozenset[str] = frozenset({
    # generic
    "com", "net", "org", "info", "biz", "name", "pro", "mobi", "xxx",
    "aero", "asia", "cat", "coop", "int", "jobs", "museum", "tel", "travel",
    "edu", "gov", "mil", "arpa",
    # new gTLDs commonly seen
    "io", "ai", "app", "dev", "cloud", "tech", "online", "site", "xyz",
    "co", "me", "tv", "cc", "ly", "sh", "gg", "fm", "to", "ws", "is",
    "systems", "network", "digital", "email", "solutions", "services",
    "software", "security", "host", "domains", "tools", "support", "team",
    "group", "agency", "finance", "capital", "ventures", "consulting",
    "store", "shop", "blog", "news", "media", "games", "run", "zone",
    # country codes (broad but common)
    "us", "uk", "ca", "au", "nz", "de", "fr", "es", "it", "nl", "be", "ch",
    "at", "se", "no", "fi", "dk", "ie", "pt", "pl", "cz", "sk", "hu", "ro",
    "gr", "ru", "ua", "by", "lt", "lv", "ee", "jp", "cn", "kr", "in", "sg",
    "hk", "tw", "my", "th", "vn", "ph", "id", "pk", "bd", "lk", "il", "tr",
    "sa", "ae", "qa", "kw", "za", "ng", "ke", "eg", "ma", "br", "mx", "ar",
    "cl", "co", "pe", "ve", "ec", "uy", "py", "bo",
    "eu",
    # internal / private-use suffixes common in AD and lab networks
    "local", "corp", "lan", "internal", "intranet", "intra", "home", "localdomain",
    "priv", "private", "ad", "lab", "domain", "localnet",
})

# Suffixes that mark an internal (non-public) DNS zone. Domain placeholders keep
# them (acme.local -> client1.local) so "this is an AD domain" stays visible.
INTERNAL_TLDS: frozenset[str] = frozenset({
    "local", "corp", "lan", "internal", "intranet", "intra", "home", "localdomain",
    "priv", "private", "lab", "localnet",
})

# When a 2-label token's final label is also a file extension, treat it as a
# filename rather than a domain (e.g. README.md, service.sh). 3+ label tokens
# are still treated as domains.
FILE_EXTS: frozenset[str] = frozenset({
    "txt", "md", "log", "json", "yaml", "yml", "xml", "html", "htm", "csv",
    "tsv", "ini", "cfg", "conf", "toml", "env", "sh", "bash", "zsh", "ps1",
    "bat", "cmd", "py", "pyc", "rb", "pl", "php", "js", "ts", "jsx", "tsx",
    "go", "rs", "java", "class", "jar", "c", "h", "cpp", "hpp", "cs", "swift",
    "png", "jpg", "jpeg", "gif", "bmp", "svg", "webp", "ico", "pdf", "doc",
    "docx", "xls", "xlsx", "ppt", "pptx", "zip", "tar", "gz", "tgz", "bz2",
    "xz", "7z", "rar", "iso", "img", "bin", "exe", "dll", "so", "dylib",
    "db", "sqlite", "sql", "bak", "tmp", "lock", "pid", "key", "pem", "crt",
    "cer", "pfx", "p12", "pcap", "pcapng", "dmp", "core", "map", "min",
})

# Generic subdomain / service labels that are NOT host-identifying and are kept
# as-is when decomposing an FQDN (so "mail.acme.com" -> "mail.client1.example").
# Anything else that looks like a specific host (has a digit, or is all-caps) is
# redacted as a hostname instead.
GENERIC_SUBDOMAINS: frozenset[str] = frozenset({
    "www", "mail", "smtp", "imap", "pop", "pop3", "mx", "ns", "dns", "ftp",
    "sftp", "vpn", "api", "cdn", "static", "assets", "web", "gw", "gateway",
    "proxy", "portal", "remote", "autodiscover", "owa", "m", "mobile", "app",
    "apps", "dev", "test", "qa", "stage", "staging", "prod", "uat", "intranet",
    "extranet", "git", "ci", "cd", "vcs", "repo", "wiki", "docs", "support",
    "help", "status", "monitor", "grafana", "kibana", "login", "auth", "sso",
    "ldap", "ad", "dc", "corp", "internal", "local", "lan", "ns1", "ns2",
    "mail1", "mail2", "smtp1", "smtp2",
})

# ---------------------------------------------------------------------------
# Allow / stop lists (never redact these; never ship them to the LLM either)
# ---------------------------------------------------------------------------
# Technical words that look host/identifier-ish but are not client-identifying.
ALLOWLIST: frozenset[str] = frozenset(w.lower() for w in {
    "localhost", "root", "admin", "administrator", "system", "guest", "user",
    "nobody", "daemon", "www-data", "sudo", "bash", "sh", "zsh", "python",
    "python3", "java", "node", "npm", "git", "docker", "kubectl", "ssh",
    "scp", "curl", "wget", "nmap", "netcat", "ncat", "powershell", "cmd",
    "tcp", "udp", "icmp", "http", "https", "ftp", "smb", "ldap", "dns",
    "dhcp", "snmp", "ntp", "rdp", "winrm", "kerberos", "ntlm", "null",
    "true", "false", "none", "error", "warning", "info", "debug", "trace",
    "get", "post", "put", "delete", "head", "options", "patch",
    "windows", "linux", "unix", "macos", "ubuntu", "debian", "centos",
    "redhat", "fedora", "kali", "server", "client", "service", "default",
    "enabled", "disabled", "success", "failed", "failure", "ok", "test",
    "example", "sample", "demo", "foo", "bar", "baz", "lorem", "ipsum",
    "readme", "license", "makefile", "dockerfile",
})

# Built-in / default account names that are NOT client-identifying - every
# Windows or Unix host has them - so they are never redacted (the hashes and
# other secrets on the same line still are). To force-redact one anyway, list
# it explicitly under config "usernames" (config terms bypass this exemption).
DEFAULT_ACCOUNTS: frozenset[str] = frozenset({
    # Windows / Active Directory built-ins (RIDs 500-504 and friends)
    "administrator", "administrador", "administrateur", "guest", "krbtgt",
    "defaultaccount", "wdagutilityaccount", "anonymous", "anonymous logon",
    # Windows service / virtual accounts
    "system", "localsystem", "networkservice", "localservice",
    "trustedinstaller", "iusr", "iwam", "msdtc", "dwm-1", "dwm-2", "dwm-3",
    "umfd-0", "umfd-1", "umfd-2",
    # Unix / Linux built-ins commonly seen in /etc/passwd and shadow dumps
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
    "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats",
    "nobody", "sshd", "syslog", "messagebus", "systemd-network",
    "systemd-resolve", "systemd-timesync", "_apt", "tss", "uuidd", "tcpdump",
    "landscape", "pollinate", "ftp", "halt", "shutdown", "operator", "adm",
    # more Linux / distro system accounts
    "dbus", "polkitd", "rtkit", "colord", "geoclue", "avahi", "avahi-autoipd",
    "chrony", "ntp", "dnsmasq", "nscd", "sssd", "statd", "gdm", "lightdm",
    "sddm", "pulse", "systemd-coredump", "systemd-oom", "kernoops", "whoopsie",
    "usbmux", "saned", "hplip", "cups", "cups-pk-helper", "scanner", "memcache",
    "haproxy", "debian-exim", "debian-snmp", "epmd", "rabbitmq", "elasticsearch",
    # common default service accounts
    "mysql", "postgres", "mongodb", "redis", "nginx", "apache", "tomcat",
    "oracle", "named", "dovecot", "postfix", "rpc", "rpcuser", "nfsnobody",
    # macOS service accounts (most are underscore-prefixed; see SERVICE_ACCT_RE
    # in detectors.py, which exempts any _-prefixed system account generically)
    "_mdnsresponder", "_www", "_sshd", "_spotlight", "_windowserver",
    "_coreaudiod", "_locationd", "_softwareupdate", "_appstore", "_usbmuxd",
    "_taskgated", "_networkd", "_distnote", "_trustd", "_mbsetupuser", "_ard",
    "_appleevents", "_analyticsd", "_timed", "_nearbyd", "_hidd", "_logd",
    "_displaypolicyd", "_nsurlsessiond", "_driverkit", "_appinstalld",
    "_installer", "_installassistant", "_securityagent", "_fpsd", "_assetcache",
    "_captiveagent", "_ctkd", "_applepay", "_coremediaiod", "_launchservicesd",
    "_iconservices", "_postfix", "_dovecot", "_dovenull", "_calendar",
    "_teamsserver", "_devicemgr", "_gamecontrollerd", "_oahd", "_mobileasset",
    "_findmydevice", "_datadetectors", "_diskimagesiod", "_unknown", "_cvmsroot",
})

# Well-known, non-secret hash constants that must NOT be redacted: the blank LM
# hash and the NT hash of an empty password (ubiquitous in secretsdump output),
# plus the empty-string digests for the common algorithms. These are public
# constants, so keeping them leaks nothing while preserving useful signal (e.g.
# "this account has no password set"). Compared case-insensitively.
DEFAULT_HASHES: frozenset[str] = frozenset({
    "aad3b435b51404eeaad3b435b51404ee",  # blank LM hash (LM disabled / empty)
    "aad3b435b51404ee",                  # single LM half of empty
    "31d6cfe0d16ae931b73c59d7e0c089c0",  # NT hash of the empty password
    "d41d8cd98f00b204e9800998ecf8427e",  # MD5("")
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # SHA1("")
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # SHA256("")
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",  # SHA512("")
})

# A compact English stopword list to keep LLM candidate noise down.
STOPWORDS: frozenset[str] = frozenset({
    "the", "and", "for", "are", "but", "not", "you", "all", "any", "can",
    "had", "her", "was", "one", "our", "out", "day", "get", "has", "him",
    "his", "how", "man", "new", "now", "old", "see", "two", "way", "who",
    "boy", "did", "its", "let", "put", "say", "she", "too", "use", "that",
    "this", "with", "have", "from", "they", "will", "would", "there", "their",
    "what", "about", "which", "when", "make", "like", "time", "just", "know",
    "take", "into", "year", "your", "good", "some", "them", "then", "than",
    "also", "been", "were", "more", "over", "only", "such", "most", "must",
})

# Generic technical acronyms used ONLY to cut noise from LLM candidate
# extraction and pattern-based config suggestions. Deliberately NOT in
# ALLOWLIST: ALLOWLIST suppresses redaction, and several of these (nat, mac,
# soc, iam, ...) are plausible real usernames/hostnames that must still redact.
COMMON_ACRONYMS: frozenset[str] = frozenset({
    "api", "mac", "url", "uri", "ssl", "tls", "cpu", "ram", "gpu", "cidr",
    "vlan", "mtu", "ttl", "sql", "csv", "xml", "yaml", "html", "css", "pdf",
    "cve", "cvss", "waf", "edr", "siem", "soc", "iam", "mfa", "otp", "jwt",
    "saml", "oauth", "dmz", "nat", "acl", "gpo", "spn", "upn", "vpn", "wan",
    # protocols / networking
    "tcp", "udp", "icmp", "arp", "dns", "dhcp", "smtp", "imap", "pop3", "ntp",
    "snmp", "ldap", "ldaps", "rdp", "ssh", "sftp", "ftp", "http", "https", "smb",
    "nfs", "rpc", "bgp", "ospf", "osi", "lan", "vnet", "vpc", "sdwan", "ipsec",
    "ike", "ssid", "wpa", "wpa2", "wpa3", "eap", "radius", "mx", "ns",
    # platforms / products / firmware
    "bios", "uefi", "tpm", "os", "aws", "gcp", "m365", "o365", "aad", "entra",
    "sso", "idp", "erp", "crm", "plm", "qms", "mes", "scada", "ics", "plc", "hmi",
    "dcs", "rtu", "ot", "iot", "ad", "adcs", "adfs", "gpu", "ssd", "nas", "san",
    "vm", "vms", "esxi", "rbac", "pam", "dlp", "xdr", "ndr", "ids", "ips", "ngfw",
    "utm", "nac", "iam", "pki", "hsm", "kms",
    # orgs, standards, frameworks
    "nist", "iso", "ieee", "ietf", "rfc", "owasp", "mitre", "cisa", "pci",
    "dss", "hipaa", "gdpr", "sox", "fedramp", "cmmc", "nerc", "cip", "soc2", "sp",
    # roles and business terms
    "ceo", "cio", "ciso", "cto", "cfo", "coo", "vp", "svp", "evp", "hr", "it",
    "llc", "inc", "ltd", "plc", "gmbh", "corp", "co", "llp",
    "roe", "sow", "nda", "msa", "poc", "pii", "phi", "sla", "faq", "tbd", "n/a",
    "usa", "uk", "eu", "us", "cn", "apac", "emea", "hq",
    # document words often typed in capitals
    "note", "warning", "important", "confidential", "draft", "final", "subject",
    "re", "fw", "fwd", "attn", "cc", "bcc", "todo",
})

# Corporate words too generic to identify anyone. A configured client name that
# is another configured name plus only these words ("Morvex Technologies" next
# to "Morvex") reuses that name's placeholder ("Client1 Technologies"), and
# --suggest-config never offers one of these alone as a client name.
GENERIC_ORG_WORDS: frozenset[str] = frozenset({
    "global", "national", "american", "international", "united", "first", "general",
    "advanced", "applied", "digital", "data", "tech", "technology", "technologies",
    "systems", "solutions", "services", "group", "holdings", "partners", "consulting",
    "security", "software", "network", "networks", "new", "north", "south", "east", "west",
    "central", "pacific", "atlantic", "capital", "financial", "bank", "health", "energy",
    "power", "industries", "enterprises", "associates", "company", "management", "media",
    "inc", "inc.", "llc", "ltd", "ltd.", "limited", "corp", "corp.", "corporation", "co",
    "co.", "plc", "gmbh", "llp", "ag", "sa", "bv", "nv",
})

# Third-party product / platform words. A suggested term made only of these
# (plus generic words and acronyms) names a vendor product, not the client:
# "Microsoft Azure", "M365 - Email (Microsoft Exchange Online)".
VENDOR_WORDS: frozenset[str] = frozenset({
    "microsoft", "azure", "office", "exchange", "online", "teams", "outlook", "sharepoint",
    "onedrive", "windows", "server", "email", "mail", "google", "workspace", "gmail", "amazon",
    "aws", "cloud", "oracle", "sap", "salesforce", "cisco", "meraki", "fortinet", "fortigate",
    "palo", "alto", "vmware", "vsphere", "citrix", "okta", "duo", "crowdstrike", "splunk",
    "linux", "ubuntu", "red", "hat", "apple", "macos", "ios", "android", "zoom", "slack",
    "jira", "confluence", "github", "gitlab", "docker", "kubernetes", "entra", "intune",
    "defender", "sentinel", "teams", "dynamics", "power", "bi", "platform", "workspaces",
})

# Public reference sites (vendor advisories, standards bodies, CVE databases).
# A domain whose registered part is listed here is kept readable: it is not
# client data, and redacting it breaks references ("domain3.example/plugins/").
# Multi-tenant hosting domains (onmicrosoft.com, sharepoint.com, windows.net,
# amazonaws.com, okta.com ...) are deliberately NOT listed: their subdomains
# name the client. Turn off with "keep_public_domains": false.
PUBLIC_DOMAINS: frozenset[str] = frozenset({
    "wordpress.org", "microsoft.com", "cisco.com", "vmware.com", "broadcom.com",
    "oracle.com", "dell.com", "hp.com", "hpe.com", "ibm.com", "redhat.com", "ubuntu.com",
    "debian.org", "fortinet.com", "paloaltonetworks.com", "juniper.net", "f5.com",
    "citrix.com", "apple.com", "android.com", "mozilla.org", "chromium.org",
    "nist.gov", "cisa.gov", "nsa.gov", "cert.org", "ncsc.gov.uk", "mitre.org", "cve.org",
    "first.org", "owasp.org", "sans.org", "ietf.org", "rfc-editor.org", "iana.org",
    "w3.org", "iso.org", "pcisecuritystandards.org", "cisecurity.org",
    "php.net", "python.org", "openssh.com", "openssl.org", "apache.org", "nginx.org",
    "nginx.com", "jquery.com", "nodejs.org", "npmjs.com", "pypi.org", "golang.org",
    "rust-lang.org", "kernel.org", "postgresql.org", "mysql.com", "mariadb.org",
    "github.com", "gitlab.com", "wikipedia.org", "exploit-db.com", "cvedetails.com",
    "rapid7.com", "tenable.com", "qualys.com", "portswigger.net", "metasploit.com",
    "nmap.org", "wireshark.org", "kali.org", "hashcat.net", "impacket.org",
    "crowdstrike.com", "sophos.com", "sentinelone.com", "mandiant.com",
    "veracode.com", "snyk.io", "letsencrypt.org", "ssllabs.com",
})

# Trailing role codes in hostnames (MVXDC01 = MVX + DC + 01). Stripped when
# deriving a site/org prefix pattern from several hostnames.
HOST_ROLE_CODES: tuple[str, ...] = (
    "ADFS", "EXCH", "PROD", "PRINT", "FILE", "MAIL", "BKP", "SQL", "SRV", "SVR", "ESX",
    "PRN", "NAS", "APP", "WEB", "DEV", "TST", "PRD", "RTR", "DC", "FS", "DB", "EX", "VM",
    "WS", "LT", "PC", "BK", "FW", "SW", "AP", "CA",
)
# Prefixes too generic to become a hostname pattern (Windows defaults etc.).
GENERIC_HOST_PREFIXES: frozenset[str] = frozenset({
    "HOST", "SERVER", "SRV", "WIN", "DESKTOP", "LAPTOP", "PC", "WS", "VM", "NODE", "DC",
    "PRINTER", "ROUTER", "SWITCH", "LOCALHOST", "TEST", "DEV",
})

# ---------------------------------------------------------------------------
# LLM defaults (local OpenWebUI, OpenAI-compatible endpoint)
# ---------------------------------------------------------------------------
DEFAULT_LLM_URL = "http://localhost:3000"
DEFAULT_LLM_PATH = "/api/chat/completions"
DEFAULT_LLM_MODEL = "gpt-oss:20b"
DEFAULT_LLM_TIMEOUT = 30.0
# --suggest-config sends text chunks; a 20B model needs longer than a token batch.
DEFAULT_SUGGEST_TIMEOUT = 180.0
DEFAULT_LLM_MAX_CANDIDATES = 200   # --redact: unknown tokens asked about per run
DEFAULT_LLM_BATCH = 25             # --redact: tokens per request
DEFAULT_LLM_CHUNK_CHARS = 4000     # --suggest-config: text per request
DEFAULT_LLM_MAX_CHUNKS = 0         # 0 = scan the whole input
LLM_CHUNK_OVERLAP = 300            # chars of the previous chunk repeated for context
LLM_MIN_CHUNK_CHARS = 600          # a timed-out chunk is halved down to this size

# Private-use sentinels used during the two-phase unredaction pass.
SENTINEL_OPEN = ""
SENTINEL_CLOSE = ""
