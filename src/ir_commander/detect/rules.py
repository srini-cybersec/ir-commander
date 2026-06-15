"""Built-in MITRE ATT&CK-tagged detection rules.

Each rule subclasses :class:`Rule` and inspects the normalized event list,
returning zero or more :class:`~ir_commander.models.Finding` objects. Rules are
intentionally small and independent so the pack is easy to audit and extend.

The pack covers credential-access brute force, account manipulation and
persistence, malicious shell activity, web-application attacks, and suspicious
process/network state.
"""

from __future__ import annotations

import abc
import re
from collections import defaultdict

from ..config import Config
from ..models import Event, Finding, Severity


class Rule(abc.ABC):
    """Base class for detection rules."""

    rule_id: str = ""
    title: str = ""
    severity: Severity = Severity.MEDIUM
    mitre: list[str] = []
    description: str = ""
    remediation: str = ""
    confidence: int = 80

    @abc.abstractmethod
    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        """Return findings produced by this rule for ``events``."""

    def _finding(self, events: list[Event], detail: str = "") -> Finding:
        """Construct a :class:`Finding` carrying this rule's metadata."""
        description = self.description
        if detail:
            description = f"{description} {detail}".strip()
        return Finding(
            rule_id=self.rule_id,
            title=self.title,
            severity=self.severity,
            description=description,
            remediation=self.remediation,
            mitre=list(self.mitre),
            confidence=self.confidence,
            events=events,
        )


class PredicateRule(Rule):
    """Convenience base that groups every event matching :meth:`match`.

    A single finding is produced containing all matching events, or no finding
    when nothing matches.
    """

    @abc.abstractmethod
    def match(self, event: Event) -> bool:
        """Return ``True`` if ``event`` is relevant to this rule."""

    def detail(self, matched: list[Event]) -> str:
        """Optional extra description appended to the finding."""
        return f"{len(matched)} matching event(s)."

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        matched = [e for e in events if self.match(e)]
        if not matched:
            return []
        return [self._finding(matched, self.detail(matched))]


# --------------------------------------------------------------------------- #
# Authentication: brute force and account compromise
# --------------------------------------------------------------------------- #


class SshBruteForceRule(Rule):
    """Many failed SSH logins from a single source address."""

    rule_id = "IRC-AUTH-001"
    title = "SSH brute-force attempts"
    severity = Severity.HIGH
    mitre = ["T1110"]
    description = "Repeated failed SSH authentications from one source address."
    remediation = (
        "Block the offending source, enforce key-based auth, deploy fail2ban, "
        "and confirm no account was ultimately compromised."
    )

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        by_ip: dict[str, list[Event]] = defaultdict(list)
        for event in events:
            if event.get("kind") in {"ssh_failed", "ssh_invalid_user"}:
                ip = str(event.get("src_ip", ""))
                if ip:
                    by_ip[ip].append(event)
        findings: list[Finding] = []
        for ip, evts in by_ip.items():
            if len(evts) >= config.brute_force_threshold:
                findings.append(
                    self._finding(
                        evts,
                        f"{len(evts)} failed attempts from {ip}.",
                    )
                )
        return findings


class LoginAfterBruteForceRule(Rule):
    """A successful SSH login from a host that was brute-forcing it."""

    rule_id = "IRC-AUTH-002"
    title = "Successful SSH login after brute force"
    severity = Severity.CRITICAL
    mitre = ["T1110", "T1078"]
    description = (
        "An SSH session was accepted from a source that also generated a burst "
        "of failed logins, indicating a likely successful credential guess."
    )
    remediation = (
        "Treat the account as compromised: rotate credentials, terminate "
        "sessions, and hunt for post-exploitation activity from this host."
    )

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        fails: dict[str, list[Event]] = defaultdict(list)
        for event in events:
            if event.get("kind") in {"ssh_failed", "ssh_invalid_user"}:
                fails[str(event.get("src_ip", ""))].append(event)
        findings: list[Finding] = []
        for event in events:
            if event.get("kind") != "ssh_accepted":
                continue
            ip = str(event.get("src_ip", ""))
            prior = fails.get(ip, [])
            if len(prior) >= max(3, config.brute_force_threshold - 2):
                findings.append(
                    self._finding(
                        prior[-5:] + [event],
                        f"Login as {event.get('user')} from {ip} after "
                        f"{len(prior)} failures.",
                    )
                )
        return findings


class PrivilegedAccountCreatedRule(Rule):
    """A new account was created with UID 0 (root-equivalent)."""

    rule_id = "IRC-AUTH-003"
    title = "Privileged (UID 0) account created"
    severity = Severity.CRITICAL
    mitre = ["T1136", "T1078"]
    description = "A new local account was created with UID 0 (root privileges)."
    remediation = (
        "Disable and investigate the account immediately; UID 0 accounts other "
        "than root are a hallmark of backdoor persistence."
    )

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        matched = [
            e
            for e in events
            if e.get("kind") == "user_add" and str(e.get("uid")) == "0"
        ]
        return [self._finding(matched)] if matched else []


class AccountCreatedRule(PredicateRule):
    """A new local account or group was created."""

    rule_id = "IRC-AUTH-004"
    title = "New account or group created"
    severity = Severity.MEDIUM
    mitre = ["T1136"]
    description = "A new local user account or group was created."
    remediation = "Confirm the account/group is expected and authorized; remove if not."

    def match(self, event: Event) -> bool:
        return event.get("kind") in {"user_add", "group_add"} and not (
            event.get("kind") == "user_add" and str(event.get("uid")) == "0"
        )


class RootPasswordChangeRule(PredicateRule):
    """The root account password was changed."""

    rule_id = "IRC-AUTH-005"
    title = "Root password changed"
    severity = Severity.HIGH
    mitre = ["T1098"]
    description = "The password for the root account was changed."
    remediation = "Verify the change was authorized; if not, treat root as compromised."

    def match(self, event: Event) -> bool:
        return (
            event.get("kind") == "password_change" and str(event.get("user")) == "root"
        )


class SudoFailureRule(Rule):
    """Repeated sudo authentication failures (privilege-escalation probing)."""

    rule_id = "IRC-AUTH-006"
    title = "Repeated sudo authentication failures"
    severity = Severity.MEDIUM
    mitre = ["T1548"]
    description = "Multiple failed sudo attempts suggest privilege-escalation probing."
    remediation = "Review sudoers policy and confirm the user's intent."

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        by_user: dict[str, list[Event]] = defaultdict(list)
        for event in events:
            if event.get("kind") == "sudo_auth_failure":
                by_user[str(event.get("user"))].append(event)
        return [
            self._finding(evts, f"{len(evts)} failures for {user}.")
            for user, evts in by_user.items()
            if len(evts) >= 3
        ]


# --------------------------------------------------------------------------- #
# Shell command activity
# --------------------------------------------------------------------------- #

_REVERSE_SHELL = re.compile(
    r"(bash\s+-i\b.*?(/dev/tcp|/dev/udp))"
    r"|(/dev/(tcp|udp)/\d)"
    r"|(\bnc\b.*?-e\b)|(\bncat\b.*?-e\b)"
    r"|(socat\b.*?(exec|system))"
    r"|(python[0-9.]*\b.*?(pty\.spawn|socket\.socket.*subprocess))"
    r"|(perl\b.*?-e.*?(socket|exec))"
    r"|(mkfifo\b.*?\|.*?(nc|bash|sh)\b)",
    re.IGNORECASE,
)
_DOWNLOAD_EXEC = re.compile(
    r"(curl|wget)\b[^\n|]*?\|\s*(sudo\s+)?(ba)?sh\b"
    r"|(curl|wget)\b[^\n;]*?-O\s*-[^\n|]*?\|\s*(ba)?sh\b",
    re.IGNORECASE,
)
_LOG_TAMPER = re.compile(
    r"(history\s+-c)"
    r"|(rm\s+(-[a-z]*\s+)*[^\n]*\.bash_history)"
    r"|(>\s*/var/log/\S+)|(truncate\s+-s\s*0\s+/var/log)"
    r"|(\bshred\b)|(unset\s+HISTFILE)|(export\s+HISTFILE=/dev/null)",
    re.IGNORECASE,
)
_CRED_ACCESS = re.compile(
    r"(cat|less|more|cp|tail|head)\b[^\n]*?/etc/(shadow|gshadow)"
    r"|(\bmimikatz\b)|(\bunshadow\b)|(\bjohn\b\s)|(\bhashcat\b)"
    r"|(cat\b[^\n]*?\.ssh/id_(rsa|ed25519|dsa))"
    r"|(/etc/passwd\b[^\n]*?\bunshadow\b)",
    re.IGNORECASE,
)
_PERSISTENCE = re.compile(
    r"(crontab\s+-)|(>>?\s*/etc/cron)|(/etc/cron\.[a-z]+/)"
    r"|(>>?\s*\S*authorized_keys)|(systemctl\s+(enable|--user\s+enable))"
    r"|(>>?\s*/etc/rc\.local)|(>>?\s*/etc/systemd/system/)"
    r"|(echo\b[^\n]*>>\s*~?/?\.?(bashrc|profile|bash_profile))",
    re.IGNORECASE,
)
_DEFENSE_EVASION = re.compile(
    r"(systemctl\s+stop\s+(firewalld|ufw|auditd))"
    r"|(ufw\s+disable)|(setenforce\s+0)|(iptables\s+-F)"
    r"|(\bchattr\b\s+[+-]i)|(service\s+\S+\s+stop)",
    re.IGNORECASE,
)
_BASE64_EXEC = re.compile(
    r"(base64\s+(-d|--decode)\b[^\n]*\|\s*(ba)?sh)"
    r"|(echo\b[^\n]*\|\s*base64\s+(-d|--decode)\b[^\n]*\|)"
    r"|(python[0-9.]*\b[^\n]*b64decode)",
    re.IGNORECASE,
)
_RECON = re.compile(
    r"^\s*(whoami|id|uname(\s+-a)?|hostname|w|last|"
    r"netstat\b|ss\b|ifconfig|ip\s+a(ddr)?|arp\b|"
    r"cat\s+/etc/(passwd|issue|os-release)|lscpu|crontab\s+-l)\b",
    re.IGNORECASE,
)


def _is_command(event: Event) -> bool:
    return event.get("kind") in {"shell_command", "sudo_command"}


def _command_text(event: Event) -> str:
    return str(event.get("command", ""))


class _CommandRegexRule(PredicateRule):
    """Shared base for command rules matching a compiled pattern."""

    pattern: re.Pattern[str]

    def match(self, event: Event) -> bool:
        return _is_command(event) and bool(self.pattern.search(_command_text(event)))


class ReverseShellRule(_CommandRegexRule):
    rule_id = "IRC-CMD-001"
    title = "Reverse shell execution"
    severity = Severity.CRITICAL
    mitre = ["T1059"]
    description = "A command spawned an interactive reverse shell to a remote host."
    remediation = (
        "Isolate the host, identify the C2 endpoint, and perform full IR; a "
        "reverse shell indicates active hands-on-keyboard compromise."
    )
    pattern = _REVERSE_SHELL


class DownloadExecRule(_CommandRegexRule):
    rule_id = "IRC-CMD-002"
    title = "Download-and-execute (curl/wget pipe to shell)"
    severity = Severity.HIGH
    mitre = ["T1059", "T1105"]
    description = "Remote content was piped directly into a shell interpreter."
    remediation = (
        "Identify and analyze the downloaded payload; block the source URL and "
        "scan for dropped artifacts."
    )
    pattern = _DOWNLOAD_EXEC


class LogTamperRule(_CommandRegexRule):
    rule_id = "IRC-CMD-003"
    title = "Log or shell-history tampering"
    severity = Severity.HIGH
    mitre = ["T1070"]
    description = "Commands attempted to clear history or truncate/wipe logs."
    remediation = (
        "Preserve remaining logs from a trusted source (forwarder/SIEM); "
        "anti-forensic activity strongly implies a knowledgeable intruder."
    )
    pattern = _LOG_TAMPER


class CredentialAccessRule(_CommandRegexRule):
    rule_id = "IRC-CMD-004"
    title = "Credential access / dumping"
    severity = Severity.HIGH
    mitre = ["T1003", "T1552"]
    description = "Commands accessed credential stores or ran cracking tools."
    remediation = "Rotate exposed credentials and SSH keys; hunt for lateral movement."
    pattern = _CRED_ACCESS


class PersistenceRule(_CommandRegexRule):
    rule_id = "IRC-CMD-005"
    title = "Persistence mechanism establishment"
    severity = Severity.HIGH
    mitre = ["T1053", "T1098", "T1543"]
    description = (
        "Commands modified cron, systemd, rc.local, shell profiles, or "
        "authorized_keys to maintain access."
    )
    remediation = (
        "Audit the modified persistence location and remove unauthorized entries."
    )
    pattern = _PERSISTENCE


class DefenseEvasionRule(_CommandRegexRule):
    rule_id = "IRC-CMD-006"
    title = "Defense impairment"
    severity = Severity.MEDIUM
    mitre = ["T1562"]
    description = "Commands disabled firewalls, SELinux, auditing, or set immutability."
    remediation = "Re-enable security controls and review why they were disabled."
    pattern = _DEFENSE_EVASION


class Base64ExecRule(_CommandRegexRule):
    rule_id = "IRC-CMD-007"
    title = "Obfuscated (base64) command execution"
    severity = Severity.MEDIUM
    mitre = ["T1027", "T1059"]
    description = "A base64-encoded payload was decoded and executed inline."
    remediation = "Decode the payload to determine intent and scope of activity."
    pattern = _BASE64_EXEC


class ReconClusterRule(Rule):
    """A cluster of discovery commands indicating post-access enumeration."""

    rule_id = "IRC-CMD-008"
    title = "Host reconnaissance / discovery cluster"
    severity = Severity.LOW
    mitre = ["T1082", "T1033"]
    description = "Several system-discovery commands were run in sequence."
    remediation = "Correlate with the session timeline to scope attacker activity."

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        matched = [
            e for e in events if _is_command(e) and _RECON.search(_command_text(e))
        ]
        if len(matched) >= 3:
            return [self._finding(matched, f"{len(matched)} discovery commands.")]
        return []


# --------------------------------------------------------------------------- #
# Web application attacks
# --------------------------------------------------------------------------- #

_SQLI = re.compile(
    r"(\bunion\b[^\n]*\bselect\b)"
    r"|(\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)"
    r"|(';--)|(\b(and|or)\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+\s*--)"
    r"|(\bselect\b[^\n]*\bfrom\b[^\n]*\binformation_schema\b)"
    r"|(\bsleep\s*\(\d+\))|(\bbenchmark\s*\()|(\bextractvalue\s*\()"
    r"|(\bwaitfor\s+delay\b)",
    re.IGNORECASE,
)
_TRAVERSAL = re.compile(
    r"(\.\./){2,}|(\.\.%2f){2,}|(/etc/passwd)|(\.\.\\){2,}"
    r"|(/proc/self/environ)|(%2e%2e%2f)",
    re.IGNORECASE,
)
_WEBSHELL = re.compile(
    r"(c99\.php)|(r57\.php)|(b374k)|(wso\.php)|(\bcmd\s*=)|(\bexec\s*=)"
    r"|(eval\s*\()|(/shell\.(php|jsp|asp|aspx))|(\bcommand\s*=)",
    re.IGNORECASE,
)
_CMD_INJECT = re.compile(
    r"(;|%3b)\s*(cat|id|whoami|uname|ls|wget|curl|nc)\b"
    r"|(\|\s*(cat|id|whoami|nc|bash|sh)\b)"
    r"|(`[^`]+`)|(\$\([^)]+\))|(%60)|(\$\{IFS\})",
    re.IGNORECASE,
)
_SCANNER_UA = re.compile(
    r"(sqlmap)|(nikto)|(nmap)|(masscan)|(wpscan)|(dirbuster)|(gobuster)"
    r"|(acunetix)|(nessus)|(\bzgrab\b)|(\bnuclei\b)",
    re.IGNORECASE,
)


def _is_http(event: Event) -> bool:
    return event.get("kind") == "http_request"


def _http_target(event: Event) -> str:
    return f"{event.get('url_decoded', '')} {event.get('url', '')}"


class WebSqliRule(PredicateRule):
    rule_id = "IRC-WEB-001"
    title = "SQL injection attempt"
    severity = Severity.HIGH
    mitre = ["T1190"]
    description = "HTTP requests contained SQL-injection payloads."
    remediation = (
        "Use parameterized queries; review whether any request succeeded (2xx)."
    )

    def match(self, event: Event) -> bool:
        return _is_http(event) and bool(_SQLI.search(_http_target(event)))


class WebTraversalRule(PredicateRule):
    rule_id = "IRC-WEB-002"
    title = "Path traversal / LFI attempt"
    severity = Severity.HIGH
    mitre = ["T1190"]
    description = "HTTP requests attempted directory traversal or local file inclusion."
    remediation = (
        "Canonicalize and validate file paths; confirm no sensitive file was served."
    )

    def match(self, event: Event) -> bool:
        return _is_http(event) and bool(_TRAVERSAL.search(_http_target(event)))


class WebShellRule(PredicateRule):
    rule_id = "IRC-WEB-003"
    title = "Web shell access"
    severity = Severity.HIGH
    mitre = ["T1505.003"]
    description = "Requests targeted known web-shell names or command parameters."
    remediation = "Locate and remove the web shell; review upload functionality and file integrity."

    def match(self, event: Event) -> bool:
        return _is_http(event) and bool(_WEBSHELL.search(_http_target(event)))


class WebCmdInjectRule(PredicateRule):
    rule_id = "IRC-WEB-004"
    title = "Command injection attempt"
    severity = Severity.HIGH
    mitre = ["T1190"]
    description = (
        "HTTP requests contained OS command-injection metacharacters and binaries."
    )
    remediation = (
        "Avoid passing user input to shells; validate and sanitize all parameters."
    )

    def match(self, event: Event) -> bool:
        return _is_http(event) and bool(_CMD_INJECT.search(_http_target(event)))


class ScannerUaRule(PredicateRule):
    rule_id = "IRC-WEB-005"
    title = "Security scanner user-agent"
    severity = Severity.MEDIUM
    mitre = ["T1595"]
    description = "Requests originated from a known vulnerability-scanner user-agent."
    remediation = (
        "Confirm scanning is authorized; otherwise block and investigate the source."
    )

    def match(self, event: Event) -> bool:
        return _is_http(event) and bool(
            _SCANNER_UA.search(str(event.get("user_agent", "")))
        )


class ForcedBrowsingRule(Rule):
    """Excessive 4xx responses from a single source (enumeration/forced browsing)."""

    rule_id = "IRC-WEB-006"
    title = "Forced browsing / enumeration"
    severity = Severity.MEDIUM
    mitre = ["T1595"]
    description = (
        "A single source generated many 4xx responses, suggesting enumeration."
    )
    remediation = (
        "Rate-limit the source and review for any successful resource discovery."
    )

    def evaluate(self, events: list[Event], config: Config) -> list[Finding]:
        by_ip: dict[str, list[Event]] = defaultdict(list)
        for event in events:
            if _is_http(event) and 400 <= int(event.get("status", 0)) < 500:
                by_ip[str(event.get("src_ip", ""))].append(event)
        return [
            self._finding(evts, f"{len(evts)} 4xx responses from {ip}.")
            for ip, evts in by_ip.items()
            if len(evts) >= 15
        ]


# --------------------------------------------------------------------------- #
# Process and network state
# --------------------------------------------------------------------------- #

_SUSPICIOUS_PROC = re.compile(
    r"(bash\s+-i\b)|(/dev/(tcp|udp)/)|(\bnc\b.*?-[le])|(socat\b.*?(exec|tcp))"
    r"|(python[0-9.]*\b.*?pty\.spawn)|(\bncat\b.*?-e)",
    re.IGNORECASE,
)
_TMP_EXEC = re.compile(r"(^|\s)(/tmp/|/dev/shm/|/var/tmp/)\S+", re.IGNORECASE)
_SUSPICIOUS_PORTS = {"4444", "1337", "31337", "6666", "12345", "9001", "8081"}


class SuspiciousProcessRule(PredicateRule):
    rule_id = "IRC-PROC-001"
    title = "Suspicious running process"
    severity = Severity.HIGH
    mitre = ["T1059"]
    description = (
        "A running process resembles a reverse shell or post-exploitation tool."
    )
    remediation = "Capture the process tree and memory, then terminate and investigate."

    def match(self, event: Event) -> bool:
        return event.get("kind") == "process" and bool(
            _SUSPICIOUS_PROC.search(str(event.get("command", "")))
        )


class TempExecutionRule(PredicateRule):
    rule_id = "IRC-PROC-002"
    title = "Process executing from temporary directory"
    severity = Severity.MEDIUM
    mitre = ["T1036"]
    description = "A process is running from /tmp, /dev/shm, or /var/tmp."
    remediation = (
        "Inspect the binary; legitimate services rarely execute from temp paths."
    )

    def match(self, event: Event) -> bool:
        return event.get("kind") == "process" and bool(
            _TMP_EXEC.search(str(event.get("command", "")))
        )


class SuspiciousListenerRule(PredicateRule):
    rule_id = "IRC-NET-001"
    title = "Listener on suspicious port"
    severity = Severity.MEDIUM
    mitre = ["T1571"]
    description = "A socket is listening on a port commonly used by C2 frameworks."
    remediation = "Map the port to its owning process and confirm it is authorized."

    def match(self, event: Event) -> bool:
        if event.get("kind") != "network_connection":
            return False
        state = str(event.get("state", "")).upper()
        port = str(event.get("local_port", ""))
        return state in {"LISTEN", "LISTENING"} and port in _SUSPICIOUS_PORTS


#: All built-in rules, instantiated once.
ALL_RULES: list[Rule] = [
    SshBruteForceRule(),
    LoginAfterBruteForceRule(),
    PrivilegedAccountCreatedRule(),
    AccountCreatedRule(),
    RootPasswordChangeRule(),
    SudoFailureRule(),
    ReverseShellRule(),
    DownloadExecRule(),
    LogTamperRule(),
    CredentialAccessRule(),
    PersistenceRule(),
    DefenseEvasionRule(),
    Base64ExecRule(),
    ReconClusterRule(),
    WebSqliRule(),
    WebTraversalRule(),
    WebShellRule(),
    WebCmdInjectRule(),
    ScannerUaRule(),
    ForcedBrowsingRule(),
    SuspiciousProcessRule(),
    TempExecutionRule(),
    SuspiciousListenerRule(),
]
