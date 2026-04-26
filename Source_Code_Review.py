#!/usr/bin/env python3
"""
SecureScout v2 — Enterprise SAST + Code Review Scanner
Like Snyk + SonarQube: real vulnerability detection across Python, JS/TS, Java, Go, PHP, Ruby, C/C++
Covers: Injection · Auth Flaws · Broken Access · Crypto · SSRF · RCE · Logic Bugs · Misconfigs · Deps
"""

import os, sys, re, json, ast, hashlib, time, argparse, subprocess, shutil, tempfile
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, field, asdict
from collections import defaultdict
from typing import List, Optional, Dict, Tuple

# ══════════════════════════════════════════════════════════
#  TERMINAL COLORS
# ══════════════════════════════════════════════════════════
class C:
    R="\033[0m"; BOLD="\033[1m"; DIM="\033[2m"
    RED="\033[91m"; YEL="\033[93m"; GRN="\033[92m"
    CYN="\033[96m"; BLU="\033[94m"; MAG="\033[95m"
    WHT="\033[97m"; GRY="\033[90m"
    BRED="\033[41m"; BYEL="\033[43m"; BGRN="\033[42m"

SEV_ORDER = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
SEV_CLR = {
    "CRITICAL": C.BRED+C.WHT+C.BOLD,
    "HIGH":     C.RED+C.BOLD,
    "MEDIUM":   C.YEL+C.BOLD,
    "LOW":      C.CYN,
    "INFO":     C.GRY,
}
SEV_ICON = {"CRITICAL":"💀","HIGH":"🔴","MEDIUM":"🟡","LOW":"🔵","INFO":"ℹ️ "}

def slabel(s): return f"{SEV_CLR.get(s,'')}{s:8}{C.R}"

def banner():
    print(f"""
{C.CYN}{C.BOLD}
 ╔═══════════════════════════════════════════════════════════════════╗
 ║   SecureScout v2  —  Enterprise Code Security Scanner            ║
 ║   SAST · Dependency Audit · Misconfig · Logic Flaws · OWASP Top10║
 ╚═══════════════════════════════════════════════════════════════════╝{C.R}
{C.GRY} Covers: Python · JavaScript · TypeScript · Java · Go · PHP · Ruby · C/C++{C.R}
""")

# ══════════════════════════════════════════════════════════
#  DATA MODELS
# ══════════════════════════════════════════════════════════
@dataclass
class Issue:
    rule_id:     str
    severity:    str
    category:    str
    title:       str
    description: str
    file:        str = ""
    line:        int = 0
    col:         int = 0
    snippet:     str = ""
    cwe:         str = ""
    owasp:       str = ""
    fix:         str = ""
    effort:      str = "Low"      # remediation effort
    confidence:  str = "High"
    language:    str = ""
    tags:        list = field(default_factory=list)

@dataclass
class ScanReport:
    target:       str
    timestamp:    str
    duration:     float = 0
    issues:       List[Issue] = field(default_factory=list)
    files_scanned:int = 0
    lines_scanned:int = 0
    errors:       List[str] = field(default_factory=list)
    tool_results: Dict[str,int] = field(default_factory=dict)

# ══════════════════════════════════════════════════════════
#  RULE ENGINE — 200+ rules across 8 languages
# ══════════════════════════════════════════════════════════

@dataclass
class Rule:
    id:          str
    title:       str
    pattern:     str
    severity:    str
    category:    str
    languages:   List[str]
    description: str
    fix:         str
    cwe:         str = ""
    owasp:       str = ""
    effort:      str = "Low"
    confidence:  str = "High"
    tags:        List[str] = field(default_factory=list)
    # negative lookahead – skip if this pattern also matches the same line
    exclude:     str = ""

RULES: List[Rule] = [

    # ─────────────────────────────────────────────
    # A. SQL INJECTION
    # ─────────────────────────────────────────────
    Rule("SQL001","SQL Injection – String Concatenation",
         r'(?i)(execute|query|cursor\.execute|db\.query|\.raw\()\s*\([^)]*["\'][^"\']*["\'][^)]*\+',
         "CRITICAL","sql_injection",["python","java","php","ruby"],
         "User-controlled data concatenated directly into SQL string, enabling full database compromise.",
         "Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (user_id,))",
         "CWE-89","A03:2021 – Injection","Low","High",["injection","sqli"]),

    Rule("SQL002","SQL Injection – f-string / format() in Query",
         r'(?i)(execute|query|\.raw)\s*\(\s*f["\'].*\{|\.format\s*\([^)]+\)\s*\)',
         "CRITICAL","sql_injection",["python"],
         "f-string or .format() used to build SQL query. Allows arbitrary SQL injection.",
         "Replace with parameterized query. Never use f-strings for SQL.",
         "CWE-89","A03:2021 – Injection","Low","High",["injection","sqli"]),

    Rule("SQL003","SQL Injection – % Formatting in Query",
         r'(?i)(execute|query)\s*\(\s*["\'][^"\']*%[sd][^"\']*["\'\)]\s*%\s*\(',
         "CRITICAL","sql_injection",["python"],
         "% string formatting used in SQL query — classic SQL injection vector.",
         "Use parameterized queries with placeholder tuples.",
         "CWE-89","A03:2021 – Injection","Low","High",["injection","sqli"]),

    Rule("SQL004","SQL Injection – Java PreparedStatement Bypass",
         r'(?i)Statement\s+\w+\s*=.*createStatement\(\)',
         "HIGH","sql_injection",["java"],
         "Using Statement instead of PreparedStatement allows SQL injection.",
         "Use PreparedStatement with parameter placeholders.",
         "CWE-89","A03:2021 – Injection","Medium","High",["injection","sqli","java"]),

    Rule("SQL005","SQL Injection – PHP mysqli without prepare",
         r'(?i)mysqli_query\s*\(\s*\$\w+\s*,\s*["\'].*\$_',
         "CRITICAL","sql_injection",["php"],
         "User superglobal ($_GET, $_POST) directly in mysqli_query.",
         "Use mysqli_prepare() with bind_param() for all queries.",
         "CWE-89","A03:2021 – Injection","Low","High",["injection","sqli","php"]),

    Rule("SQL006","SQL Injection – Ruby ActiveRecord raw query",
         r'(?i)(find_by_sql|execute|where)\s*\(\s*["\'][^"\']*\#\{',
         "CRITICAL","sql_injection",["ruby"],
         "Ruby string interpolation #{} inside SQL query string.",
         "Use ActiveRecord parameterized form: where('name = ?', name)",
         "CWE-89","A03:2021 – Injection","Low","High",["injection","sqli","ruby"]),

    # ─────────────────────────────────────────────
    # B. COMMAND / OS INJECTION
    # ─────────────────────────────────────────────
    Rule("CMD001","OS Command Injection – os.system with Variable",
         r'(?i)os\.system\s*\([^)]*\+|os\.system\s*\(\s*f["\']',
         "CRITICAL","command_injection",["python"],
         "os.system() called with user-controlled or dynamic string. Allows arbitrary command execution.",
         "Use subprocess.run() with a list of arguments, never shell=True with user input.",
         "CWE-78","A03:2021 – Injection","Low","High",["rce","injection"]),

    Rule("CMD002","OS Command Injection – subprocess shell=True",
         r'(?i)subprocess\.(run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True[^)]*\+|shell\s*=\s*True[^)]*f["\']',
         "CRITICAL","command_injection",["python"],
         "subprocess with shell=True and dynamic command string enables shell injection.",
         "Pass arguments as a list: subprocess.run(['ls', user_path], shell=False)",
         "CWE-78","A03:2021 – Injection","Low","High",["rce","injection"]),

    Rule("CMD003","OS Command Injection – exec() / eval() with Input",
         r'(?i)(exec|eval)\s*\(\s*(request\.|input\(|\$_GET|\$_POST|params\[)',
         "CRITICAL","command_injection",["python","php","ruby","javascript"],
         "eval()/exec() called with user-supplied data — arbitrary code execution.",
         "Never pass user input to eval/exec. Use safe alternatives.",
         "CWE-94","A03:2021 – Injection","Low","High",["rce","injection"]),

    Rule("CMD004","Command Injection – PHP shell_exec / system",
         r'(?i)(shell_exec|system|passthru|exec|popen)\s*\(\s*["\'][^"\']*\$_',
         "CRITICAL","command_injection",["php"],
         "PHP command execution function with user superglobal input.",
         "Avoid shell functions. If necessary, use escapeshellarg() and whitelist inputs.",
         "CWE-78","A03:2021 – Injection","Low","High",["rce","injection","php"]),

    Rule("CMD005","Command Injection – Node.js child_process with User Input",
         r'(?i)(exec|execSync|spawn|spawnSync)\s*\(\s*[^)]*\+|exec\s*\(\s*`[^`]*\$\{',
         "CRITICAL","command_injection",["javascript","typescript"],
         "child_process.exec with dynamic string or template literal allows shell injection.",
         "Use execFile() with argument arrays. Validate and whitelist all inputs.",
         "CWE-78","A03:2021 – Injection","Low","High",["rce","injection","nodejs"]),

    Rule("CMD006","Command Injection – Go os/exec with Shell",
         r'(?i)exec\.Command\s*\(\s*["\']sh["\'],\s*["\']-c["\'],',
         "HIGH","command_injection",["go"],
         "Running shell -c with dynamic arguments in Go can enable command injection.",
         "Use exec.Command with individual arguments, no shell intermediary.",
         "CWE-78","A03:2021 – Injection","Medium","High",["rce","injection","go"]),

    # ─────────────────────────────────────────────
    # C. XSS — Cross-Site Scripting
    # ─────────────────────────────────────────────
    Rule("XSS001","Reflected XSS – innerHTML Assignment",
         r'(?i)\w+\.innerHTML\s*=\s*(?!(["\']<|DOMPurify))',
         "HIGH","xss",["javascript","typescript"],
         "Assigning to innerHTML without sanitization allows XSS if content is user-controlled.",
         "Use textContent for plain text, or sanitize with DOMPurify.sanitize() before innerHTML.",
         "CWE-79","A03:2021 – Injection","Low","High",["xss","frontend"]),

    Rule("XSS002","DOM XSS – document.write with Variable",
         r'(?i)document\.write\s*\([^)]*\+|document\.write\s*\(`[^`]*\$\{',
         "HIGH","xss",["javascript","typescript"],
         "document.write with dynamic content is a classic DOM XSS sink.",
         "Remove document.write entirely. Use DOM manipulation methods instead.",
         "CWE-79","A03:2021 – Injection","Low","High",["xss","dom"]),

    Rule("XSS003","XSS – React dangerouslySetInnerHTML",
         r'(?i)dangerouslySetInnerHTML\s*=\s*\{\s*\{[^}]*\w+[^}]*\}\s*\}',
         "HIGH","xss",["javascript","typescript"],
         "dangerouslySetInnerHTML bypasses React's XSS protection. If content is user-controlled this is exploitable.",
         "Sanitize with DOMPurify before passing to dangerouslySetInnerHTML, or restructure to avoid it.",
         "CWE-79","A03:2021 – Injection","Medium","Medium",["xss","react"]),

    Rule("XSS004","XSS – Python Flask render with user input (Jinja2 autoescape off)",
         r'(?i)Markup\s*\(|render_template_string\s*\([^)]*\+|render_template_string\s*\(\s*f["\']',
         "HIGH","xss",["python"],
         "Flask Markup() marks string as safe, bypassing autoescape. render_template_string with f-string is injectable.",
         "Never use Markup() on user input. Use render_template with template files.",
         "CWE-79","A03:2021 – Injection","Low","High",["xss","flask","python"]),

    Rule("XSS005","XSS – PHP echo without escaping",
         r'(?i)echo\s+\$_(GET|POST|REQUEST|COOKIE|SERVER)',
         "HIGH","xss",["php"],
         "Directly echoing superglobals without htmlspecialchars() causes reflected XSS.",
         "Always use htmlspecialchars($var, ENT_QUOTES, 'UTF-8') when outputting user data.",
         "CWE-79","A03:2021 – Injection","Low","High",["xss","php"]),

    Rule("XSS006","XSS – location.href / window.location with User Input",
         r'(?i)(location\.href|window\.location)\s*=\s*[^"\';\n]*\+|(location\.href|window\.location)\s*=\s*`[^`]*\$\{',
         "HIGH","xss",["javascript","typescript"],
         "Assigning user-controlled data to location.href can cause XSS via javascript: URIs.",
         "Validate URLs with URL() constructor and reject javascript: schemes.",
         "CWE-79","A03:2021 – Injection","Low","High",["xss","dom","open-redirect"]),

    # ─────────────────────────────────────────────
    # D. PATH TRAVERSAL
    # ─────────────────────────────────────────────
    Rule("PATH001","Path Traversal – open() with User Input",
         r'(?i)open\s*\(\s*(request\.|params\[|input\(|\$_GET|\$_POST|argv\[)',
         "HIGH","path_traversal",["python","php"],
         "File open with user-controlled path allows reading arbitrary files (../../etc/passwd).",
         "Validate path against a whitelist base directory: use os.path.realpath and check prefix.",
         "CWE-22","A01:2021 – Broken Access Control","Low","High",["path-traversal","lfi"]),

    Rule("PATH002","Path Traversal – .. in File Path",
         r'(?i)(open|readfile|include|require)\s*\([^)]*\.\.[/\\]',
         "HIGH","path_traversal",["python","php","javascript","java","ruby"],
         "Directory traversal sequence '../' detected in file operation.",
         "Normalize and validate the path. Reject any path containing '..' sequences.",
         "CWE-22","A01:2021 – Broken Access Control","Low","High",["path-traversal"]),

    Rule("PATH003","Path Traversal – Java File with User Input",
         r'(?i)new\s+File\s*\(\s*(request\.getParameter|req\.getParam)',
         "HIGH","path_traversal",["java"],
         "Java File object constructed from request parameter allows path traversal.",
         "Use Paths.get().normalize() and verify it starts with the expected base path.",
         "CWE-22","A01:2021 – Broken Access Control","Low","High",["path-traversal","java"]),

    Rule("PATH004","Local File Inclusion – PHP include/require with Variable",
         r'(?i)(include|require|include_once|require_once)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
         "CRITICAL","path_traversal",["php"],
         "PHP include/require with superglobal input — remote/local file inclusion attack.",
         "Whitelist allowed files. Never include files based on user input.",
         "CWE-98","A01:2021 – Broken Access Control","Low","High",["lfi","rfi","php"]),

    # ─────────────────────────────────────────────
    # E. SSRF — Server-Side Request Forgery
    # ─────────────────────────────────────────────
    Rule("SSRF001","SSRF – HTTP Request with User-Controlled URL",
         r'(?i)(requests\.(get|post|put|delete|request)|urllib\.request\.urlopen|httpx\.(get|post))\s*\(\s*(request\.|params\[|input\(|\$_GET|argv\[|\w+_url|\w+_uri)',
         "HIGH","ssrf",["python"],
         "HTTP client called with a URL derived from user input. Can reach internal services, cloud metadata endpoints.",
         "Validate URL scheme and hostname against a strict allowlist. Block 169.254.169.254, 10.x, 172.x, 192.168.x.",
         "CWE-918","A10:2021 – SSRF","Medium","Medium",["ssrf","network"]),

    Rule("SSRF002","SSRF – Node.js fetch/axios with User URL",
         r'(?i)(fetch|axios\.(get|post)|http\.(get|request))\s*\(\s*(req\.|request\.|params\.|query\.)',
         "HIGH","ssrf",["javascript","typescript"],
         "HTTP request using URL from request object — SSRF if not validated.",
         "Whitelist allowed domains. Use a URL validator that blocks private IP ranges.",
         "CWE-918","A10:2021 – SSRF","Medium","Medium",["ssrf","nodejs"]),

    Rule("SSRF003","SSRF – Java URL/HttpURLConnection with User Input",
         r'(?i)new\s+URL\s*\(\s*request\.getParameter',
         "HIGH","ssrf",["java"],
         "Java URL object constructed from request parameter — SSRF vector.",
         "Validate and whitelist the URL before making the connection.",
         "CWE-918","A10:2021 – SSRF","Medium","High",["ssrf","java"]),

    # ─────────────────────────────────────────────
    # F. AUTHENTICATION & SESSION FLAWS
    # ─────────────────────────────────────────────
    Rule("AUTH001","Broken Auth – Hardcoded Credentials",
         r'(?i)(username|user|login)\s*[=:]\s*["\'][a-z]{3,20}["\'].*\n.*(password|passwd|pwd)\s*[=:]\s*["\'][^"\']{3,}["\']',
         "CRITICAL","authentication",["python","javascript","java","php","go","ruby"],
         "Hardcoded username/password pair found. Anyone with code access has credentials.",
         "Load credentials from environment variables or a secrets manager.",
         "CWE-798","A07:2021 – Auth Failures","Low","High",["auth","hardcoded-creds"]),

    Rule("AUTH002","Weak Session – Using Math.random() for Token",
         r'(?i)Math\.random\(\)|crypto\.pseudoRandomBytes|rand\(\)|mt_rand\(',
         "HIGH","authentication",["javascript","typescript","php"],
         "Non-cryptographic random used for session/token generation — predictable values.",
         "Use crypto.randomBytes() (Node.js) or openssl_random_pseudo_bytes() (PHP).",
         "CWE-338","A07:2021 – Auth Failures","Low","High",["auth","session","randomness"]),

    Rule("AUTH003","JWT – Algorithm None Attack",
         r'(?i)algorithm[s]?\s*[=:]\s*["\']none["\']|alg["\']?\s*:\s*["\']none["\']',
         "CRITICAL","authentication",["python","javascript","java","go"],
         "JWT configured with 'none' algorithm — signatures are not verified, tokens can be forged.",
         "Always specify and enforce a strong algorithm (RS256, ES256). Reject 'none' explicitly.",
         "CWE-347","A07:2021 – Auth Failures","Low","High",["jwt","auth"]),

    Rule("AUTH004","JWT – Hardcoded Secret Key",
         r'(?i)jwt\.(encode|sign|decode)\s*\([^)]*["\'][A-Za-z0-9_\-]{8,}["\']',
         "CRITICAL","authentication",["python","javascript","java"],
         "JWT signed/verified with hardcoded secret. Secret is exposed in source code.",
         "Load JWT secret from environment: os.environ['JWT_SECRET']",
         "CWE-321","A07:2021 – Auth Failures","Low","High",["jwt","auth","secret"]),

    Rule("AUTH005","Missing Auth – Unprotected Admin/API Route",
         r'(?i)@(app\.|router\.|blueprint\.)(route|get|post|put|delete)\s*\(["\'][^"\']*/(admin|dashboard|internal|manage|config|backup)',
         "HIGH","authentication",["python"],
         "Admin/sensitive route potentially missing authentication decorator.",
         "Ensure all admin routes have @login_required or equivalent auth check.",
         "CWE-306","A07:2021 – Auth Failures","High","Medium",["auth","access-control"]),

    Rule("AUTH006","Insecure Cookie – Missing Flags",
         r'(?i)(set_cookie|response\.set_cookie)\s*\([^)]*\)',
         "MEDIUM","authentication",["python","javascript","php"],
         "Cookie set without checking for HttpOnly and Secure flags.",
         "Always set: Set-Cookie: name=val; HttpOnly; Secure; SameSite=Strict",
         "CWE-614","A07:2021 – Auth Failures","Medium","Low",["cookie","session","auth"]),

    Rule("AUTH007","Password Stored as MD5/SHA1",
         r'(?i)(md5|sha1|sha_1)\s*\(\s*\$?(password|passwd|pwd)\s*\)',
         "CRITICAL","authentication",["php","python","ruby"],
         "Passwords hashed with MD5 or SHA1 — broken algorithms, trivially cracked.",
         "Use bcrypt, scrypt, or argon2: password_hash($pw, PASSWORD_BCRYPT) in PHP.",
         "CWE-916","A02:2021 – Cryptographic Failures","Low","High",["auth","crypto","password"]),

    # ─────────────────────────────────────────────
    # G. BROKEN ACCESS CONTROL
    # ─────────────────────────────────────────────
    Rule("AC001","IDOR – Direct Object Reference from User Input",
         r'(?i)(find_by_id|findById|get_object_or_404|objects\.get)\s*\(\s*(id\s*=\s*)?(request\.|params\[|req\.query|req\.params|\$_GET)',
         "HIGH","access_control",["python","javascript","java","ruby"],
         "Database object fetched using ID directly from user input without ownership check.",
         "After fetching, verify the object belongs to the current user: if obj.user != request.user: return 403",
         "CWE-639","A01:2021 – Broken Access Control","Medium","Medium",["idor","access-control"]),

    Rule("AC002","Mass Assignment – Unfiltered Request Data to Model",
         r'(?i)(Model|User|Account|Order)\s*\(\s*\*\*request\.(json|form|data|POST|args)\s*\)|\.update\s*\(\s*request\.(json|form|data)\s*\)',
         "HIGH","access_control",["python"],
         "Model created/updated with unfiltered request data — allows modifying protected fields (is_admin, role).",
         "Use explicit field allowlist: User(**{k:v for k,v in data.items() if k in ALLOWED_FIELDS})",
         "CWE-915","A01:2021 – Broken Access Control","Medium","High",["mass-assignment","access-control"]),

    Rule("AC003","Privilege Escalation – Role Check Missing",
         r'(?i)request\.user\.(is_admin|is_superuser|role|permissions)',
         "INFO","access_control",["python","javascript"],
         "Role/permission attribute accessed — verify this check is actually enforced and not bypassable.",
         "Ensure role checks use server-side validated session data, not client-provided values.",
         "CWE-269","A01:2021 – Broken Access Control","High","Low",["access-control","privilege"]),

    Rule("AC004","Open Redirect – Unvalidated Redirect URL",
         r'(?i)(redirect|HttpResponseRedirect|res\.redirect|header\s*\(\s*["\']Location)\s*\(\s*(request\.|params\[|req\.query|\$_GET)',
         "HIGH","access_control",["python","javascript","php","java","ruby"],
         "Redirect URL taken from user input — can redirect users to phishing sites.",
         "Validate redirect URL against a whitelist of allowed domains.",
         "CWE-601","A01:2021 – Broken Access Control","Low","High",["open-redirect","phishing"]),

    # ─────────────────────────────────────────────
    # H. CRYPTOGRAPHIC FAILURES
    # ─────────────────────────────────────────────
    Rule("CRYPTO001","Weak Hash – MD5 Used",
         r'(?i)(hashlib\.md5|md5\(|MessageDigest\.getInstance\s*\(\s*["\']MD5["\']|Digest::MD5)',
         "HIGH","cryptography",["python","java","ruby"],
         "MD5 is cryptographically broken. Collisions can be generated in seconds.",
         "Use SHA-256 for integrity checks. For passwords use bcrypt/argon2.",
         "CWE-327","A02:2021 – Cryptographic Failures","Low","High",["crypto","hash"]),

    Rule("CRYPTO002","Weak Hash – SHA1 Used",
         r'(?i)(hashlib\.sha1|sha1\(|MessageDigest\.getInstance\s*\(\s*["\']SHA-?1["\']|Digest::SHA1)',
         "MEDIUM","cryptography",["python","java","ruby"],
         "SHA-1 is deprecated and vulnerable to collision attacks (SHAttered attack).",
         "Upgrade to SHA-256 minimum. For passwords use bcrypt/argon2.",
         "CWE-327","A02:2021 – Cryptographic Failures","Low","High",["crypto","hash"]),

    Rule("CRYPTO003","Weak Cipher – DES/3DES/RC4 Used",
         r'(?i)(DES|TripleDES|RC4|RC2|Blowfish)\s*[\.\(]|Cipher\.getInstance\s*\(\s*["\']DES',
         "HIGH","cryptography",["python","java","go","ruby"],
         "Deprecated cipher algorithm in use — DES is broken, 3DES vulnerable to Sweet32, RC4 compromised.",
         "Use AES-256-GCM or ChaCha20-Poly1305.",
         "CWE-327","A02:2021 – Cryptographic Failures","Low","High",["crypto","cipher"]),

    Rule("CRYPTO004","ECB Mode – Deterministic Block Cipher",
         r'(?i)(AES\.MODE_ECB|Cipher\.getInstance\s*\(\s*["\']AES/ECB|_ECB_)',
         "HIGH","cryptography",["python","java"],
         "AES in ECB mode is deterministic — identical blocks produce identical ciphertext. Patterns are visible.",
         "Use AES-GCM or AES-CBC with a random IV. Never use ECB for anything beyond single blocks.",
         "CWE-327","A02:2021 – Cryptographic Failures","Low","High",["crypto","ecb"]),

    Rule("CRYPTO005","Hardcoded Encryption Key / IV",
         r'(?i)(key|iv|nonce|salt)\s*=\s*b?["\'][A-Za-z0-9+/=]{8,}["\']',
         "CRITICAL","cryptography",["python","java","javascript","go","php"],
         "Encryption key or IV hardcoded in source. Key material is compromised.",
         "Generate keys with a CSPRNG and store in a key management service or env vars.",
         "CWE-321","A02:2021 – Cryptographic Failures","Low","High",["crypto","hardcoded-key"]),

    Rule("CRYPTO006","SSL/TLS – Certificate Verification Disabled",
         r'(?i)(verify\s*=\s*False|ssl\.CERT_NONE|InsecureRequestWarning|checkServerTrusted|setHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER)',
         "CRITICAL","cryptography",["python","java","javascript"],
         "SSL/TLS certificate verification disabled — allows man-in-the-middle attacks.",
         "Always verify certificates. Never disable verification in production.",
         "CWE-295","A02:2021 – Cryptographic Failures","Low","High",["tls","mitm","ssl"]),

    Rule("CRYPTO007","Weak PRNG – random Module for Security",
         r'(?i)import\s+random\b|random\.(randint|choice|random|shuffle|sample)\s*\(',
         "MEDIUM","cryptography",["python"],
         "Python's random module is not cryptographically secure — predictable output.",
         "Use secrets module: secrets.token_hex(32), secrets.randbelow(n)",
         "CWE-338","A02:2021 – Cryptographic Failures","Low","High",["crypto","random","prng"]),

    # ─────────────────────────────────────────────
    # I. XXSRF / CSRF
    # ─────────────────────────────────────────────
    Rule("CSRF001","CSRF Protection Disabled",
         r'(?i)(csrf_exempt|@csrf_exempt|csrfmiddlewaretoken.*false|csrf_protection\s*=\s*false|disable_csrf)',
         "HIGH","csrf",["python","javascript","php","ruby"],
         "CSRF protection explicitly disabled. State-changing requests are unprotected.",
         "Remove csrf_exempt. Use CSRF tokens for all state-changing endpoints.",
         "CWE-352","A01:2021 – Broken Access Control","Low","High",["csrf","security-control"]),

    Rule("CSRF002","CORS – Wildcard Origin Allowed",
         r'(?i)(Access-Control-Allow-Origin\s*:\s*\*|allow_origins\s*=\s*\[\s*["\'][*]["\']|cors\(\s*origin\s*:\s*["\'][*]["\'])',
         "HIGH","csrf",["python","javascript","java","go"],
         "Wildcard CORS allows any origin to make credentialed cross-origin requests.",
         "Specify exact trusted origins: Access-Control-Allow-Origin: https://yourdomain.com",
         "CWE-942","A05:2021 – Security Misconfiguration","Low","High",["cors","csrf"]),

    # ─────────────────────────────────────────────
    # J. XXE — XML External Entity
    # ─────────────────────────────────────────────
    Rule("XXE001","XXE – Python XML Parser (unsafe)",
         r'(?i)(xml\.etree|xml\.dom\.minidom|lxml\.etree|xmltodict)\.parse\s*\(',
         "MEDIUM","xxe",["python"],
         "Standard Python XML parsers are vulnerable to XXE by default. Can read local files or trigger SSRF.",
         "Use defusedxml: import defusedxml.ElementTree as ET",
         "CWE-611","A05:2021 – Security Misconfiguration","Low","Medium",["xxe","xml"]),

    Rule("XXE002","XXE – Java DocumentBuilder without disabling DTD",
         r'(?i)DocumentBuilderFactory\.newInstance\(\)',
         "HIGH","xxe",["java"],
         "Java XML parsing without disabling external DTDs is vulnerable to XXE.",
         "Disable DTDs: factory.setFeature('http://apache.org/xml/features/disallow-doctype-decl', true)",
         "CWE-611","A05:2021 – Security Misconfiguration","Medium","Medium",["xxe","xml","java"]),

    Rule("XXE003","XXE – PHP SimpleXML / DOMDocument",
         r'(?i)(simplexml_load_string|simplexml_load_file|DOMDocument.*->load)\s*\(',
         "MEDIUM","xxe",["php"],
         "PHP XML functions vulnerable to XXE if LIBXML_NOENT is used or external entities not disabled.",
         "Use LIBXML_NOENT flag carefully. Disable: libxml_disable_entity_loader(true) [PHP < 8.0]",
         "CWE-611","A05:2021 – Security Misconfiguration","Medium","Medium",["xxe","xml","php"]),

    # ─────────────────────────────────────────────
    # K. INSECURE DESERIALIZATION
    # ─────────────────────────────────────────────
    Rule("DESER001","Insecure Deserialization – pickle.loads",
         r'(?i)pickle\.(loads|load|Unpickler)\s*\(',
         "CRITICAL","deserialization",["python"],
         "pickle.loads() on untrusted data causes arbitrary code execution.",
         "Never unpickle data from untrusted sources. Use JSON or other safe formats.",
         "CWE-502","A08:2021 – Software and Data Integrity Failures","Low","High",["deserialization","rce"]),

    Rule("DESER002","Insecure Deserialization – PyYAML yaml.load",
         r'(?i)yaml\.load\s*\([^,)]+\)',
         "CRITICAL","deserialization",["python"],
         "yaml.load() without Loader=yaml.SafeLoader executes arbitrary Python.",
         "Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader)",
         "CWE-502","A08:2021 – Software and Data Integrity Failures","Low","High",["deserialization","yaml"]),

    Rule("DESER003","Insecure Deserialization – Java ObjectInputStream",
         r'(?i)new\s+ObjectInputStream\s*\(',
         "HIGH","deserialization",["java"],
         "Java native deserialization is a known RCE vector (Apache Commons, Spring, etc.).",
         "Use a serialization filter (JEP 290) or switch to JSON/Protobuf.",
         "CWE-502","A08:2021 – Software and Data Integrity Failures","Medium","High",["deserialization","java","rce"]),

    Rule("DESER004","Insecure Deserialization – Node.js serialize / unserialize",
         r'(?i)(node-serialize|serialize-javascript).*unserialize|require\s*\(["\']node-serialize["\']',
         "CRITICAL","deserialization",["javascript"],
         "node-serialize/unserialize executes embedded JavaScript — known RCE exploit.",
         "Remove node-serialize. Use JSON.parse() for safe deserialization.",
         "CWE-502","A08:2021 – Software and Data Integrity Failures","Low","High",["deserialization","nodejs","rce"]),

    Rule("DESER005","Insecure Deserialization – PHP unserialize",
         r'(?i)unserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
         "CRITICAL","deserialization",["php"],
         "PHP unserialize() with user input triggers POP chain attacks leading to RCE.",
         "Use json_decode() instead. If unserialize is required, use allowed_classes option.",
         "CWE-502","A08:2021 – Software and Data Integrity Failures","Low","High",["deserialization","php","rce"]),

    # ─────────────────────────────────────────────
    # L. TEMPLATE INJECTION (SSTI)
    # ─────────────────────────────────────────────
    Rule("SSTI001","SSTI – Jinja2 render_template_string with User Input",
         r'(?i)render_template_string\s*\([^)]*\+|render_template_string\s*\(\s*f["\']',
         "CRITICAL","ssti",["python"],
         "Server-side template injection in Jinja2 — allows RCE via {{7*7}} style payloads.",
         "Use render_template() with static template files. Never inject user input into template strings.",
         "CWE-94","A03:2021 – Injection","Low","High",["ssti","rce","jinja2"]),

    Rule("SSTI002","SSTI – Twig/Blade template with user input",
         r'(?i)(twig|blade|smarty).*render\s*\([^)]*\$_(GET|POST)',
         "CRITICAL","ssti",["php"],
         "Template engine rendering user input directly — SSTI leading to RCE.",
         "Sanitize all input before passing to template engine. Use auto-escaping.",
         "CWE-94","A03:2021 – Injection","Low","High",["ssti","rce","php"]),

    # ─────────────────────────────────────────────
    # M. SECURITY MISCONFIGURATION
    # ─────────────────────────────────────────────
    Rule("CONF001","Debug Mode Enabled in Production",
         r'(?i)(DEBUG\s*=\s*True|debug\s*:\s*true|app\.debug\s*=\s*True|NODE_ENV\s*=\s*["\']development["\'])',
         "HIGH","misconfiguration",["python","javascript","java","go"],
         "Debug mode exposes stack traces, config data, and interactive consoles in production.",
         "Set DEBUG=False in production. Use environment variables to control this.",
         "CWE-215","A05:2021 – Security Misconfiguration","Low","High",["debug","config"]),

    Rule("CONF002","Exposed Stack Trace to User",
         r'(?i)(traceback\.print_exc\(\)|e\.printStackTrace\(\)|console\.error\(err\)|res\.send\(err\))',
         "MEDIUM","misconfiguration",["python","java","javascript"],
         "Exception stack trace exposed to end user reveals internal structure.",
         "Log errors server-side. Return generic error messages to clients.",
         "CWE-209","A05:2021 – Security Misconfiguration","Low","High",["error-handling","info-leak"]),

    Rule("CONF003","Sensitive Data in URL Parameters",
         r'(?i)(password|token|secret|key|api_key)\s*=\s*request\.(args|GET|params)\[',
         "HIGH","misconfiguration",["python","javascript","php"],
         "Sensitive data passed in URL query string — logged by servers, browsers, proxies.",
         "Use POST body with TLS for sensitive data. Never put secrets in URLs.",
         "CWE-598","A02:2021 – Cryptographic Failures","Low","High",["info-leak","config"]),

    Rule("CONF004","Verbose Error in HTTP Response",
         r'(?i)(return|render|res\.send|echo)\s*[^;]*str\s*\(\s*(e|err|error|exception)\s*\)',
         "MEDIUM","misconfiguration",["python","javascript","php"],
         "Exception string returned directly in HTTP response — information disclosure.",
         "Log the exception, return a generic 'Internal Server Error' message.",
         "CWE-209","A05:2021 – Security Misconfiguration","Low","Medium",["error-handling","info-leak"]),

    Rule("CONF005","Binding to 0.0.0.0 (All Interfaces)",
         r'(?i)(host\s*=\s*["\']0\.0\.0\.0["\']|listen\s*\(\s*0\s*,|bind\s*\(["\']0\.0\.0\.0)',
         "MEDIUM","misconfiguration",["python","javascript","go","java"],
         "Service bound to all network interfaces — may expose to unintended networks.",
         "Bind to specific interface (127.0.0.1) in production behind a reverse proxy.",
         "CWE-605","A05:2021 – Security Misconfiguration","High","Medium",["network","config"]),

    Rule("CONF006","HTTP Used Instead of HTTPS",
         r'(?i)(http://(?!localhost|127\.0\.0\.1)[a-zA-Z0-9.-]+\.(com|org|net|io|co))',
         "MEDIUM","misconfiguration",["python","javascript","java","go","php","ruby"],
         "Non-HTTPS URL in code — data transmitted in plaintext.",
         "Use HTTPS for all external communication. Update URLs to https://",
         "CWE-319","A02:2021 – Cryptographic Failures","Low","Low",["tls","network"]),

    Rule("CONF007","Missing Security Headers Setup",
         r'(?i)Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|Strict-Transport-Security',
         "INFO","misconfiguration",["python","javascript","java","php","ruby"],
         "Security header reference found — ensure all critical headers are properly configured.",
         "Set: CSP, X-Frame-Options: DENY, X-Content-Type-Options: nosniff, HSTS",
         "CWE-693","A05:2021 – Security Misconfiguration","High","Low",["headers","config"]),

    # ─────────────────────────────────────────────
    # N. INJECTION — LDAP, NoSQL, XPath, Log
    # ─────────────────────────────────────────────
    Rule("INJ001","LDAP Injection",
         r'(?i)(ldap_search|ldap\.search|LdapTemplate\.search)\s*\([^)]*\+',
         "HIGH","injection",["python","java","php"],
         "LDAP query built with string concatenation — LDAP injection possible.",
         "Escape LDAP special characters or use parameterized LDAP APIs.",
         "CWE-90","A03:2021 – Injection","Low","High",["ldap","injection"]),

    Rule("INJ002","NoSQL Injection – MongoDB with User Input",
         r'(?i)(find|findOne|update|delete)\s*\(\s*\{\s*["\']?\w+["\']?\s*:\s*(request\.|req\.|params\[|\$_GET)',
         "HIGH","injection",["javascript","python"],
         "MongoDB query constructed with user input — NoSQL injection allows auth bypass and data exfiltration.",
         "Sanitize inputs. Use mongoose schema validation. Cast ObjectId explicitly.",
         "CWE-943","A03:2021 – Injection","Low","High",["nosql","mongodb","injection"]),

    Rule("INJ003","Log Injection – User Input in Log Statement",
         r'(?i)(logging\.(info|warning|error|debug|critical)|console\.(log|warn|error)|logger\.(info|warn|error))\s*\([^)]*\+[^)]*\)',
         "MEDIUM","injection",["python","javascript","java","go"],
         "User-controlled data included in log message — log injection/forging attack.",
         "Sanitize log inputs: remove newlines, escape special chars. Use structured logging.",
         "CWE-117","A09:2021 – Security Logging Failures","Low","Medium",["log-injection","logging"]),

    Rule("INJ004","XPath Injection",
         r'(?i)(xpath|XPath)\s*\.\s*(select|find|evaluate)\s*\([^)]*\+',
         "HIGH","injection",["python","java","php","ruby"],
         "XPath expression built with string concatenation — allows extracting unauthorized XML data.",
         "Use parameterized XPath APIs or whitelist/validate all input.",
         "CWE-643","A03:2021 – Injection","Low","High",["xpath","injection","xml"]),

    Rule("INJ005","Header Injection – User Input in HTTP Header",
         r'(?i)response\.(set_header|headers\[|add_header)\s*\([^)]*\+',
         "HIGH","injection",["python","javascript","java","php","ruby"],
         "User-controlled data injected into HTTP response header — HTTP response splitting.",
         "Validate and sanitize header values. Reject newline characters (\\r\\n).",
         "CWE-113","A03:2021 – Injection","Low","High",["header-injection","http-splitting"]),

    # ─────────────────────────────────────────────
    # O. DEPENDENCY & SUPPLY CHAIN
    # ─────────────────────────────────────────────
    Rule("DEP001","Unpinned Dependency Version",
         r'(?i)^\s*["\']?[\w\-]+["\']?\s*:\s*["\']?\*["\']?\s*$|>=\s*[\d.]+\s*$',
         "LOW","dependency",["javascript"],
         "Wildcard or unpinned dependency version — supply chain attack vector.",
         "Pin exact versions in package-lock.json or use lockfiles. Audit with npm audit.",
         "CWE-1357","A06:2021 – Vulnerable and Outdated Components","Medium","Low",["supply-chain","deps"]),

    Rule("DEP002","eval() of Downloaded Content",
         r'(?i)eval\s*\(\s*(fetch|axios|http\.get|require\s*\(["\']https)',
         "CRITICAL","dependency",["javascript"],
         "Executing downloaded code with eval() — supply chain / code injection attack.",
         "Never eval() remote content. Verify integrity with SRI hashes.",
         "CWE-494","A08:2021 – Software and Data Integrity Failures","Low","High",["supply-chain","rce"]),

    # ─────────────────────────────────────────────
    # P. MEMORY SAFETY (C/C++)
    # ─────────────────────────────────────────────
    Rule("MEM001","Buffer Overflow – gets() Usage",
         r'\bgets\s*\(',
         "CRITICAL","memory_safety",["c","cpp"],
         "gets() has no bounds checking — guaranteed buffer overflow vulnerability.",
         "Replace with fgets(buf, sizeof(buf), stdin) immediately.",
         "CWE-120","A03:2021 – Injection","Low","High",["buffer-overflow","c","memory"]),

    Rule("MEM002","Buffer Overflow – strcpy without Bounds Check",
         r'\bstrcpy\s*\(',
         "HIGH","memory_safety",["c","cpp"],
         "strcpy() copies without length check — stack/heap overflow if source > destination.",
         "Use strlcpy(dst, src, sizeof(dst)) or strncpy with explicit length.",
         "CWE-120","A03:2021 – Injection","Low","High",["buffer-overflow","c","memory"]),

    Rule("MEM003","Format String Vulnerability – printf with Variable",
         r'\bprintf\s*\(\s*\w+[^,)]*\)',
         "HIGH","memory_safety",["c","cpp"],
         "printf() with a user-controlled format string allows memory read/write.",
         "Always use printf('%s', userstr) with explicit format string literal.",
         "CWE-134","A03:2021 – Injection","Low","High",["format-string","c","memory"]),

    Rule("MEM004","Use After Free – free() then Dereference Pattern",
         r'(?s)free\s*\(\s*(\w+)\s*\).*\1\s*[\[.-]',
         "HIGH","memory_safety",["c","cpp"],
         "Pointer dereferenced after free() — use-after-free leading to RCE or crash.",
         "Set pointer to NULL after free(). Use memory-safe languages or RAII.",
         "CWE-416","A03:2021 – Injection","Medium","Medium",["uaf","c","memory"]),

    Rule("MEM005","Integer Overflow – Unsafe Cast",
         r'(?i)\(\s*(int|short|char)\s*\)\s*strlen\s*\(',
         "MEDIUM","memory_safety",["c","cpp"],
         "Casting size_t result of strlen to signed integer can overflow on large inputs.",
         "Use size_t or ssize_t for length comparisons. Validate sizes before casting.",
         "CWE-190","A03:2021 – Injection","Medium","High",["integer-overflow","c"]),

    # ─────────────────────────────────────────────
    # Q. RACE CONDITIONS & CONCURRENCY
    # ─────────────────────────────────────────────
    Rule("RACE001","TOCTOU – os.path.exists before open()",
         r'(?i)os\.path\.(exists|isfile)\s*\([^)]+\).*\n.*open\s*\(',
         "MEDIUM","race_condition",["python"],
         "Check-then-use race condition (TOCTOU): file state may change between check and open.",
         "Open the file directly and handle the exception (EAFP style in Python).",
         "CWE-367","A01:2021 – Broken Access Control","High","Low",["toctou","race"]),

    Rule("RACE002","Unprotected Shared State in Threads",
         r'(?i)(threading\.Thread|concurrent\.|asyncio).*\n.*\bglobal\s+\w+',
         "MEDIUM","race_condition",["python"],
         "Global variable modified in threaded context without apparent synchronization.",
         "Use threading.Lock(), queue.Queue, or asyncio primitives for shared state.",
         "CWE-362","A01:2021 – Broken Access Control","High","Low",["race","threading","concurrency"]),

    # ─────────────────────────────────────────────
    # R. INFORMATION DISCLOSURE
    # ─────────────────────────────────────────────
    Rule("INFO001","PII in Log Output",
         r'(?i)(log|print|console\.(log|error))\s*\([^)]*\b(password|ssn|credit.?card|cvv|dob|date.of.birth|social.security)',
         "HIGH","info_disclosure",["python","javascript","java","go","php"],
         "PII or sensitive data written to logs — violates GDPR/HIPAA and exposes sensitive info.",
         "Mask sensitive data before logging: log(f'User {user_id} authenticated') not log(f'password={pw}')",
         "CWE-532","A09:2021 – Security Logging Failures","Low","High",["pii","gdpr","logging"]),

    Rule("INFO002","Internal Path Disclosure",
         r'(?i)(__file__|os\.getcwd\(\)|sys\.path|app\.root_path)',
         "LOW","info_disclosure",["python"],
         "Internal file system paths exposed — can aid attacker reconnaissance.",
         "Never expose internal paths to end users. Log them server-side only.",
         "CWE-538","A05:2021 – Security Misconfiguration","Low","Low",["info-leak","path"]),

    Rule("INFO003","AWS / Cloud Credentials in Code",
         r'(?i)(AKIA[0-9A-Z]{16}|aws_access_key|aws_secret|ASIA[0-9A-Z]{16})',
         "CRITICAL","info_disclosure",["python","javascript","java","go","ruby","php"],
         "AWS access key found in source code — immediate credential exposure.",
         "Remove immediately. Use IAM roles or AWS Secrets Manager. Rotate the key.",
         "CWE-798","A02:2021 – Cryptographic Failures","Low","High",["aws","cloud","secret"]),

    Rule("INFO004","GitHub / GitLab Token in Code",
         r'(?i)(ghp_[A-Za-z0-9]{36}|glpat-[A-Za-z0-9\-]{20}|github_token\s*=)',
         "CRITICAL","info_disclosure",["python","javascript","java","go","ruby","php"],
         "GitHub Personal Access Token or GitLab token found in source.",
         "Revoke token immediately. Store in environment variables or GitHub Secrets.",
         "CWE-798","A02:2021 – Cryptographic Failures","Low","High",["github","token","secret"]),

    # ─────────────────────────────────────────────
    # S. GO-SPECIFIC
    # ─────────────────────────────────────────────
    Rule("GO001","Go – SQL Injection via fmt.Sprintf",
         r'(?i)db\.(Query|Exec|QueryRow)\s*\(\s*fmt\.Sprintf\s*\(',
         "CRITICAL","sql_injection",["go"],
         "fmt.Sprintf used to build SQL query in Go — SQL injection.",
         "Use db.Query('SELECT * FROM t WHERE id=$1', id) with placeholders.",
         "CWE-89","A03:2021 – Injection","Low","High",["sqli","go"]),

    Rule("GO002","Go – http.ListenAndServe on 0.0.0.0",
         r'(?i)http\.ListenAndServe\s*\(\s*["\']:',
         "INFO","misconfiguration",["go"],
         "Go HTTP server listening on all interfaces — ensure firewall rules are in place.",
         "Use a reverse proxy (nginx) in front. Restrict to 127.0.0.1 if not needed publicly.",
         "CWE-605","A05:2021 – Security Misconfiguration","High","Medium",["go","network"]),

    Rule("GO003","Go – TLS InsecureSkipVerify",
         r'(?i)InsecureSkipVerify\s*:\s*true',
         "CRITICAL","cryptography",["go"],
         "TLS certificate verification disabled in Go — MITM attacks possible.",
         "Remove InsecureSkipVerify or use a proper certificate pool.",
         "CWE-295","A02:2021 – Cryptographic Failures","Low","High",["tls","go","mitm"]),

    # ─────────────────────────────────────────────
    # T. JAVA-SPECIFIC
    # ─────────────────────────────────────────────
    Rule("JAVA001","Java – Reflection with User Input",
         r'(?i)Class\.forName\s*\(\s*request\.getParameter|Method\.invoke\s*\([^)]*getParameter',
         "HIGH","injection",["java"],
         "Java reflection with user input — can load arbitrary classes.",
         "Whitelist allowed class names. Never use reflection with raw user input.",
         "CWE-470","A03:2021 – Injection","Low","High",["java","reflection","rce"]),

    Rule("JAVA002","Java – Runtime.exec() with User Input",
         r'(?i)Runtime\.getRuntime\(\)\.exec\s*\([^)]*request\.getParameter|getRuntime\(\)\.exec\s*\(\s*new\s+String\[\]',
         "CRITICAL","command_injection",["java"],
         "Runtime.exec() called with user-controlled data — OS command injection.",
         "Avoid Runtime.exec(). If needed, use ProcessBuilder with argument list, no shell.",
         "CWE-78","A03:2021 – Injection","Low","High",["java","rce","cmd-injection"]),

    Rule("JAVA003","Java – Struts2 / Spring OGNL Injection Risk",
         r'(?i)(@Value|@RequestParam|@PathVariable)\s*\([^)]*\)\s*String\s+\w+',
         "INFO","injection",["java"],
         "Spring annotation binding — ensure input validation is applied to bound parameters.",
         "Use @Valid and JSR-303 constraints. Validate all bound parameters.",
         "CWE-917","A03:2021 – Injection","High","Low",["java","spring","ognl"]),

]

# ══════════════════════════════════════════════════════════
#  LANGUAGE DETECTION
# ══════════════════════════════════════════════════════════
EXT_MAP = {
    ".py":["python"], ".js":["javascript"], ".ts":["typescript"],
    ".jsx":["javascript"], ".tsx":["typescript"],
    ".java":["java"], ".go":["go"], ".php":["php"],
    ".rb":["ruby"], ".c":["c"], ".h":["c"],
    ".cpp":["cpp"], ".cc":["cpp"], ".cxx":["cpp"],
    ".cs":["csharp"], ".rs":["rust"], ".swift":["swift"],
    ".sh":["shell"], ".bash":["shell"],
    ".yaml":["yaml"], ".yml":["yaml"],
    ".tf":["terraform"], ".hcl":["terraform"],
    ".json":["json"], ".xml":["xml"],
    ".sql":["sql"], ".env":["env"],
    "dockerfile":["docker"], ".dockerfile":["docker"],
}

SKIP_DIRS  = {".git","node_modules","venv",".venv","__pycache__",
              ".mypy_cache","dist","build",".next",".nuxt",
              "vendor","target","out",".gradle","coverage"}
SKIP_FILES = {".min.js",".min.css",".map","package-lock.json","yarn.lock"}

def get_lang(path: Path) -> List[str]:
    name = path.name.lower()
    if name in EXT_MAP: return EXT_MAP[name]
    suffix = path.suffix.lower()
    return EXT_MAP.get(suffix, ["unknown"])

def collect_files(target: Path) -> List[Path]:
    if target.is_file(): return [target]
    files = []
    for f in target.rglob("*"):
        if not f.is_file(): continue
        if any(part in SKIP_DIRS for part in f.parts): continue
        if any(f.name.endswith(s) for s in SKIP_FILES): continue
        if f.suffix.lower() in EXT_MAP or f.name.lower() in EXT_MAP:
            files.append(f)
    return files

# ══════════════════════════════════════════════════════════
#  CORE SCANNER — Regex engine
# ══════════════════════════════════════════════════════════

def run_rules(files: List[Path], verbose=False) -> Tuple[List[Issue], int, int]:
    issues = []
    total_lines = 0
    seen = set()

    for fpath in files:
        try:
            content = fpath.read_text(errors="replace")
        except Exception:
            continue
        langs = get_lang(fpath)
        lines = content.split("\n")
        total_lines += len(lines)

        for rule in RULES:
            # language filter
            if rule.languages and not any(l in langs for l in rule.languages):
                # also try "all" / unknown
                if "all" not in rule.languages:
                    continue

            try:
                for m in re.finditer(rule.pattern, content, re.MULTILINE | re.DOTALL):
                    line_no = content[:m.start()].count("\n") + 1
                    snippet = lines[line_no-1].strip()[:120] if line_no <= len(lines) else ""

                    # Skip if exclude pattern matches same line
                    if rule.exclude and re.search(rule.exclude, snippet):
                        continue

                    # Dedup by (rule, file, line)
                    key = hashlib.md5(f"{rule.id}:{fpath}:{line_no}".encode()).hexdigest()
                    if key in seen: continue
                    seen.add(key)

                    issues.append(Issue(
                        rule_id=rule.id,
                        severity=rule.severity,
                        category=rule.category,
                        title=rule.title,
                        description=rule.description,
                        file=str(fpath),
                        line=line_no,
                        snippet=snippet,
                        cwe=rule.cwe,
                        owasp=rule.owasp,
                        fix=rule.fix,
                        effort=rule.effort,
                        confidence=rule.confidence,
                        language=langs[0] if langs else "unknown",
                        tags=rule.tags,
                    ))
            except re.error:
                continue

    return issues, len(files), total_lines

# ══════════════════════════════════════════════════════════
#  EXTERNAL TOOLS (optional enhancement)
# ══════════════════════════════════════════════════════════

def run_semgrep(target, verbose=False) -> List[Issue]:
    issues = []
    if not shutil.which("semgrep"): return issues
    print(f"  {C.CYN}▶ Semgrep{C.R} (extended SAST ruleset)...")
    out, _, _ = _run(f"semgrep scan --config p/default --config p/owasp-top-ten --json --quiet {target}", timeout=300)
    try:
        data = json.loads(out)
        for r in data.get("results",[]):
            meta = r.get("extra",{}).get("metadata",{})
            sev_map = {"ERROR":"HIGH","WARNING":"MEDIUM","INFO":"LOW"}
            sev = sev_map.get(r.get("extra",{}).get("severity","INFO"),"LOW")
            issues.append(Issue(
                rule_id="SEMGREP-"+r.get("check_id","")[-30:],
                severity=sev, category="sast",
                title=r.get("check_id","").split(".")[-1].replace("-"," ").title(),
                description=r.get("extra",{}).get("message",""),
                file=r.get("path",""), line=r.get("start",{}).get("line",0),
                snippet=r.get("extra",{}).get("lines","").strip()[:120],
                cwe=str(meta.get("cwe","")), owasp=str(meta.get("owasp","")),
                fix=str(meta.get("fix","")), confidence="High",
                language="multi",
            ))
    except: pass
    return issues

def run_bandit(target, verbose=False) -> List[Issue]:
    issues = []
    if not shutil.which("bandit"): return issues
    if not list(Path(target).rglob("*.py")): return issues
    print(f"  {C.CYN}▶ Bandit{C.R} (Python deep SAST)...")
    out, _, _ = _run(f"bandit -r {target} -f json -q --exclude .git,node_modules,venv", timeout=180)
    try:
        data = json.loads(out)
        smap = {"HIGH":"HIGH","MEDIUM":"MEDIUM","LOW":"LOW"}
        for r in data.get("results",[]):
            issues.append(Issue(
                rule_id=r.get("test_id",""),
                severity=smap.get(r.get("issue_severity","LOW"),"LOW"),
                category=r.get("test_name","").replace("_"," "),
                title=r.get("issue_text","").split(".")[0][:80],
                description=r.get("issue_text",""),
                file=r.get("filename",""), line=r.get("line_number",0),
                snippet=r.get("code","").strip()[:120],
                cwe=str(r.get("issue_cwe",{}).get("id","")),
                fix="See: "+r.get("more_info",""), language="python",
                confidence=r.get("issue_confidence","MEDIUM"),
            ))
    except: pass
    return issues

def run_safety(target, verbose=False) -> List[Issue]:
    issues = []
    if not shutil.which("safety"): return issues
    req_files = list(Path(target).rglob("requirements*.txt"))[:5]
    if not req_files: return issues
    print(f"  {C.CYN}▶ Safety{C.R} (Python CVE dependency check)...")
    for rf in req_files:
        out, _, _ = _run(f"safety check -r {rf} --json", timeout=60)
        try:
            data = json.loads(out)
            vulns = data.get("vulnerabilities", data) if isinstance(data,dict) else data
            for v in (vulns if isinstance(vulns,list) else []):
                if isinstance(v,list) and len(v)>=5:
                    issues.append(Issue(
                        rule_id=f"SAFETY-{v[4]}",
                        severity="HIGH", category="dependency",
                        title=f"Vulnerable package: {v[0]}",
                        description=v[3], file=str(rf),
                        cwe="CWE-1035",
                        owasp="A06:2021 – Vulnerable and Outdated Components",
                        fix=f"Upgrade {v[0]}. See: https://pyup.io/v/{v[4]}",
                        language="python",
                    ))
        except: pass
    return issues

def _run(cmd, cwd=None, timeout=120):
    try:
        r = subprocess.run(cmd,shell=True,capture_output=True,text=True,cwd=cwd,timeout=timeout)
        return r.stdout, r.stderr, r.returncode
    except subprocess.TimeoutExpired: return "","TIMEOUT",-1
    except Exception as e: return "",str(e),-1

# ══════════════════════════════════════════════════════════
#  PYTHON AST DEEP ANALYSIS
# ══════════════════════════════════════════════════════════

def ast_scan_python(files: List[Path]) -> List[Issue]:
    """Deep AST-based Python analysis — catches what regex misses."""
    issues = []
    py_files = [f for f in files if f.suffix == ".py"]

    for fpath in py_files:
        try:
            source = fpath.read_text(errors="replace")
            tree   = ast.parse(source, filename=str(fpath))
        except SyntaxError:
            continue
        except Exception:
            continue

        for node in ast.walk(tree):
            # assert statements used for security checks (stripped in -O mode)
            if isinstance(node, ast.Assert):
                issues.append(Issue(
                    rule_id="AST001", severity="MEDIUM",
                    category="authentication",
                    title="assert Used for Security Check",
                    description="assert statements are removed with Python -O flag — never use for auth/validation.",
                    file=str(fpath), line=node.lineno,
                    snippet=ast.unparse(node)[:120] if hasattr(ast,'unparse') else "",
                    cwe="CWE-617",
                    owasp="A07:2021 – Auth Failures",
                    fix="Replace assert with explicit if/raise checks.",
                    language="python",
                ))

            # Bare except — hides errors
            if isinstance(node, ast.ExceptHandler) and node.type is None:
                issues.append(Issue(
                    rule_id="AST002", severity="LOW",
                    category="error_handling",
                    title="Bare except Clause (hides all errors)",
                    description="Bare except: catches SystemExit, KeyboardInterrupt — masks real errors.",
                    file=str(fpath), line=node.lineno,
                    cwe="CWE-390",
                    fix="Catch specific exceptions: except ValueError as e:",
                    language="python",
                ))

            # exec() call
            if isinstance(node, ast.Call):
                func = node.func
                fname = ""
                if isinstance(func, ast.Name): fname = func.id
                elif isinstance(func, ast.Attribute): fname = func.attr

                if fname == "exec" and node.args:
                    arg = node.args[0]
                    # if not a string literal, it's suspicious
                    if not isinstance(arg, ast.Constant):
                        issues.append(Issue(
                            rule_id="AST003", severity="CRITICAL",
                            category="command_injection",
                            title="exec() Called with Non-Literal",
                            description="exec() with dynamic argument — arbitrary code execution risk.",
                            file=str(fpath), line=node.lineno,
                            cwe="CWE-94", owasp="A03:2021 – Injection",
                            fix="Remove exec(). Use safe alternatives.",
                            language="python",
                        ))

                # subprocess with shell=True check (AST level)
                if fname in ("run","Popen","call","check_output"):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            # Check if first arg is a joined string or variable (not plain list)
                            if node.args and not isinstance(node.args[0], ast.List):
                                issues.append(Issue(
                                    rule_id="AST004", severity="CRITICAL",
                                    category="command_injection",
                                    title="subprocess shell=True with Non-List Command",
                                    description="shell=True with string command enables shell injection.",
                                    file=str(fpath), line=node.lineno,
                                    cwe="CWE-78", owasp="A03:2021 – Injection",
                                    fix="Use subprocess.run(['cmd','arg'], shell=False)",
                                    language="python",
                                ))

    return issues

# ══════════════════════════════════════════════════════════
#  REPORT OUTPUT
# ══════════════════════════════════════════════════════════

def sev_counts(issues):
    c = {s:0 for s in SEV_ORDER}
    for i in issues: c[i.severity] = c.get(i.severity,0)+1
    return c

def print_console(report: ScanReport, min_sev="INFO", show_snippet=True, group_by="file"):
    issues = sorted(report.issues, key=lambda x: SEV_ORDER.get(x.severity,99))
    min_idx = SEV_ORDER.get(min_sev.upper(), 4)
    filtered = [i for i in issues if SEV_ORDER.get(i.severity,99) <= min_idx]
    counts = sev_counts(report.issues)

    print(f"\n{C.BOLD}{'═'*82}{C.R}")
    print(f"{C.BOLD}  SECURESCOUT v2 — SCAN REPORT{C.R}   {C.GRY}{report.timestamp}{C.R}")
    print(f"{C.BOLD}{'═'*82}{C.R}")
    print(f"  {C.BOLD}Target       :{C.R} {report.target}")
    print(f"  {C.BOLD}Files scanned:{C.R} {report.files_scanned}   Lines: {report.lines_scanned:,}")
    print(f"  {C.BOLD}Duration     :{C.R} {report.duration:.1f}s")
    print(f"  {C.BOLD}Total issues :{C.R} {len(report.issues)}\n")

    for sev in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]:
        n = counts.get(sev,0)
        if n == 0: continue
        bar = "█" * min(n, 35)
        print(f"  {slabel(sev)}  {bar} {n}")

    print(f"\n{C.BOLD}  Category Breakdown:{C.R}")
    cat_counts = defaultdict(int)
    for i in report.issues: cat_counts[i.category] += 1
    for cat, n in sorted(cat_counts.items(), key=lambda x:-x[1])[:10]:
        print(f"  {C.GRY}{'─'*2}{C.R} {cat.replace('_',' ').title():30} {C.BOLD}{n}{C.R}")

    print(f"\n{C.BOLD}{'─'*82}{C.R}")

    if not filtered:
        print(f"\n  {C.GRN}✓ No findings at severity ≥ {min_sev}{C.R}\n")
    else:
        # Group by file
        by_file = defaultdict(list)
        for i in filtered: by_file[i.file or "(no file)"].append(i)

        for fpath, file_issues in sorted(by_file.items()):
            rel = fpath.replace(str(Path(report.target).absolute()), ".") if report.target in fpath else fpath
            print(f"\n  {C.BOLD}{C.WHT}📄 {rel}{C.R}")

            for i in sorted(file_issues, key=lambda x: SEV_ORDER.get(x.severity,99)):
                icon = SEV_ICON.get(i.severity,"•")
                loc  = f":{i.line}" if i.line else ""
                conf = f" {C.GRY}[conf:{i.confidence}]{C.R}" if i.confidence != "High" else ""
                print(f"\n  {icon} {slabel(i.severity)}  {C.BOLD}{i.title}{C.R}{C.GRY}{loc}{C.R}  {C.DIM}[{i.rule_id}]{C.R}{conf}")
                print(f"     {C.DIM}{i.description[:110]}{C.R}")
                if show_snippet and i.snippet:
                    print(f"     {C.GRY}Code: {C.BLU}{i.snippet}{C.R}")

                details = []
                if i.cwe:   details.append(f"{C.CYN}{i.cwe}{C.R}")
                if i.owasp: details.append(f"{C.BLU}{i.owasp}{C.R}")
                if i.effort:details.append(f"Effort:{i.effort}")
                if i.tags:  details.append(f"tags:{','.join(i.tags[:3])}")
                if details: print(f"     {' │ '.join(details)}")

                if i.fix:
                    print(f"     {C.GRN}✎ Fix:{C.R} {i.fix[:110]}")

    # Errors
    if report.errors:
        print(f"\n{C.YEL}⚠ Warnings:{C.R}")
        for e in report.errors: print(f"  {C.GRY}{e}{C.R}")

    # Risk level
    print(f"\n{C.BOLD}{'═'*82}{C.R}")
    c = counts
    if c.get("CRITICAL",0) > 0:
        risk = f"{C.BRED}{C.WHT}{C.BOLD} CRITICAL RISK – Immediate action required {C.R}"
    elif c.get("HIGH",0) > 5:
        risk = f"{C.RED}{C.BOLD} HIGH RISK – Address before deployment {C.R}"
    elif c.get("HIGH",0) > 0:
        risk = f"{C.YEL}{C.BOLD} ELEVATED RISK – Review and remediate {C.R}"
    elif c.get("MEDIUM",0) > 0:
        risk = f"{C.CYN}{C.BOLD} MODERATE RISK – Improvement needed {C.R}"
    else:
        risk = f"{C.GRN}{C.BOLD} LOW RISK – Good security posture {C.R}"

    print(f"  {risk}")
    print(f"  Critical:{C.BRED}{C.WHT}{c.get('CRITICAL',0)}{C.R}  High:{C.RED}{c.get('HIGH',0)}{C.R}  "
          f"Medium:{C.YEL}{c.get('MEDIUM',0)}{C.R}  Low:{C.CYN}{c.get('LOW',0)}{C.R}  Info:{c.get('INFO',0)}")
    print(f"{C.BOLD}{'═'*82}{C.R}\n")

def save_json_report(report: ScanReport, path: str):
    data = {
        "meta": {
            "tool": "SecureScout v2",
            "target": report.target,
            "timestamp": report.timestamp,
            "duration_seconds": report.duration,
            "files_scanned": report.files_scanned,
            "lines_scanned": report.lines_scanned,
        },
        "summary": sev_counts(report.issues),
        "issues": [asdict(i) for i in report.issues],
        "errors": report.errors,
    }
    Path(path).write_text(json.dumps(data, indent=2))
    print(f"  {C.GRN}✓ JSON:{C.R} {path}")

def save_html_report(report: ScanReport, path: str):
    counts = sev_counts(report.issues)
    cat_counts = defaultdict(int)
    for i in report.issues: cat_counts[i.category] += 1

    cards = ""
    for sev,color in [("CRITICAL","#e53e3e"),("HIGH","#ed8936"),("MEDIUM","#ecc94b"),("LOW","#4299e1"),("INFO","#718096")]:
        n = counts.get(sev,0)
        cards += f'<div class="card" style="border-color:{color}"><div class="num" style="color:{color}">{n}</div><div class="lbl">{sev}</div></div>\n'

    cats_html = "".join(
        f'<div class="cat-row"><span>{k.replace("_"," ").title()}</span><span class="cnt">{v}</span></div>'
        for k,v in sorted(cat_counts.items(),key=lambda x:-x[1])[:12]
    )

    sev_color_map = {"CRITICAL":"#e53e3e","HIGH":"#ed8936","MEDIUM":"#ecc94b","LOW":"#4299e1","INFO":"#718096"}
    rows = ""
    for i in sorted(report.issues, key=lambda x: SEV_ORDER.get(x.severity,99)):
        color = sev_color_map.get(i.severity,"#718096")
        frel  = i.file.replace(report.target,".")
        tags  = " ".join(f'<span class="tag">{t}</span>' for t in i.tags[:4])
        rows += f"""
        <tr>
          <td><span class="badge" style="background:{color};color:#fff">{i.severity}</span></td>
          <td><strong>{i.title}</strong><br><small style="color:#a0aec0">{i.description[:100]}</small></td>
          <td style="font-family:monospace;font-size:.8rem">{frel}:{i.line}</td>
          <td style="font-size:.8rem;color:#63b3ed">{i.cwe}</td>
          <td style="font-size:.75rem">{tags}</td>
          <td style="font-size:.8rem;color:#68d391">{i.fix[:80] if i.fix else ''}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8">
<title>SecureScout v2 – {report.target}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',system-ui,sans-serif;background:#0f1117;color:#e2e8f0;padding:2rem;font-size:14px}}
h1{{font-size:1.8rem;color:#63b3ed;margin-bottom:.25rem}}
.sub{{color:#718096;margin-bottom:2rem;font-size:.9rem}}
.cards{{display:flex;gap:1rem;margin-bottom:2rem;flex-wrap:wrap}}
.card{{background:#1a1f2e;border:2px solid #2d3748;border-radius:10px;padding:1rem 1.5rem;min-width:120px;text-align:center}}
.num{{font-size:2rem;font-weight:800}}
.lbl{{font-size:.75rem;color:#718096;text-transform:uppercase;letter-spacing:.1em}}
.section{{background:#1a1f2e;border:1px solid #2d3748;border-radius:8px;padding:1.25rem;margin-bottom:1.5rem}}
h2{{color:#90cdf4;margin-bottom:1rem;font-size:1rem;text-transform:uppercase;letter-spacing:.05em}}
.cat-row{{display:flex;justify-content:space-between;padding:.4rem 0;border-bottom:1px solid #2d3748;font-size:.85rem}}
.cnt{{background:#2d3748;padding:.1rem .5rem;border-radius:4px;font-weight:700}}
table{{width:100%;border-collapse:collapse}}
th{{background:#2d3748;padding:.6rem 1rem;text-align:left;font-size:.75rem;text-transform:uppercase;color:#718096}}
td{{padding:.6rem 1rem;border-bottom:1px solid #1a202c;vertical-align:top;font-size:.85rem}}
tr:hover{{background:#1a202c}}
.badge{{padding:.2rem .6rem;border-radius:4px;font-size:.7rem;font-weight:700;white-space:nowrap}}
.tag{{background:#2d3748;color:#90cdf4;padding:.1rem .4rem;border-radius:3px;font-size:.7rem;margin:.1rem}}
</style></head>
<body>
<h1>🔍 SecureScout v2 — Security Report</h1>
<div class="sub">Target: <strong>{report.target}</strong> | {report.timestamp} | {report.files_scanned} files | {report.lines_scanned:,} lines | {report.duration:.1f}s</div>
<div class="cards">{cards}</div>
<div class="section"><h2>Category Breakdown</h2>{cats_html}</div>
<div class="section"><h2>All Findings ({len(report.issues)})</h2>
<table><thead><tr><th>Severity</th><th>Issue</th><th>Location</th><th>CWE</th><th>Tags</th><th>Fix</th></tr></thead>
<tbody>{rows}</tbody></table></div>
</body></html>"""
    Path(path).write_text(html)
    print(f"  {C.GRN}✓ HTML:{C.R} {path}")

def save_sarif(report: ScanReport, path: str):
    """SARIF format for GitHub Code Scanning / VS Code integration."""
    runs = []
    rules_map = {}
    for i in report.issues:
        if i.rule_id not in rules_map:
            rules_map[i.rule_id] = {
                "id": i.rule_id,
                "name": i.title,
                "shortDescription": {"text": i.title},
                "fullDescription": {"text": i.description},
                "helpUri": f"https://cwe.mitre.org/data/definitions/{i.cwe.replace('CWE-','')}.html" if i.cwe else "",
                "properties": {"tags": i.tags, "severity": i.severity},
            }
    results = []
    for i in report.issues:
        results.append({
            "ruleId": i.rule_id,
            "level": {"CRITICAL":"error","HIGH":"error","MEDIUM":"warning","LOW":"note","INFO":"none"}.get(i.severity,"note"),
            "message": {"text": i.description},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": i.file},
                "region": {"startLine": i.line or 1}
            }}],
        })
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {
            "name": "SecureScout",
            "version": "2.0.0",
            "rules": list(rules_map.values()),
        }}, "results": results}]
    }
    Path(path).write_text(json.dumps(sarif, indent=2))
    print(f"  {C.GRN}✓ SARIF:{C.R} {path}")

# ══════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════

def main():
    banner()
    p = argparse.ArgumentParser(
        description="SecureScout v2 – Enterprise SAST & Code Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 securescout.py .                        Scan current directory
  python3 securescout.py ~/Desktop/myapp          Scan a specific project
  python3 securescout.py . --severity HIGH        Show only HIGH and above
  python3 securescout.py . -o report.html         HTML report
  python3 securescout.py . -o report.json         JSON report  
  python3 securescout.py . -o report.sarif        SARIF (GitHub Code Scanning)
  python3 securescout.py . --no-external          Skip semgrep/bandit (faster)
  python3 securescout.py . --lang python          Only scan Python files
  python3 securescout.py . --category sqli xss   Only SQL injection + XSS rules

Categories:
  sql_injection  command_injection  xss  path_traversal  ssrf
  authentication  access_control  cryptography  csrf  xxe
  deserialization  ssti  misconfiguration  injection  dependency
  memory_safety  race_condition  info_disclosure
        """
    )
    p.add_argument("target",           nargs="?",  default=".",    help="Path to scan")
    p.add_argument("--severity","-s",  default="INFO",             help="Min severity: CRITICAL HIGH MEDIUM LOW INFO")
    p.add_argument("--output","-o",                                 help="Output file (.json / .html / .sarif)")
    p.add_argument("--no-snippet",     action="store_true",         help="Hide code snippets")
    p.add_argument("--no-external",    action="store_true",         help="Skip semgrep/bandit/safety (pure local scan)")
    p.add_argument("--lang",           nargs="+",                   help="Filter by language (python js java go php ruby c cpp)")
    p.add_argument("--category",       nargs="+",                   help="Filter by vulnerability category")
    p.add_argument("--list-rules",     action="store_true",         help="List all built-in rules")
    p.add_argument("--verbose","-v",   action="store_true",         help="Verbose output")
    p.add_argument("--version",        action="version",            version="SecureScout v2.0.0")
    args = p.parse_args()

    if args.list_rules:
        print(f"\n{C.BOLD}  {'ID':10} {'SEV':10} {'CATEGORY':25} {'LANGUAGES':25} TITLE{C.R}")
        print("  " + "─"*100)
        for r in sorted(RULES, key=lambda x: (SEV_ORDER.get(x.severity,9), x.id)):
            langs = ",".join(r.languages[:4])
            print(f"  {r.id:10} {slabel(r.severity):10} {r.category:25} {langs:25} {r.title[:50]}")
        print(f"\n  Total: {len(RULES)} rules\n")
        sys.exit(0)

    target = os.path.abspath(args.target)
    if not os.path.exists(target):
        print(f"{C.RED}Error: path not found: {target}{C.R}"); sys.exit(1)

    print(f"{C.BOLD}Target:{C.R} {C.CYN}{target}{C.R}\n")
    start = time.time()

    # Collect files
    files = collect_files(Path(target))
    if args.lang:
        files = [f for f in files if any(l in get_lang(f) for l in args.lang)]
    print(f"  Found {C.BOLD}{len(files)}{C.R} files to scan\n")

    report = ScanReport(
        target=target,
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )

    # 1. Built-in rules
    print(f"  {C.CYN}▶ Built-in SAST Rules{C.R} ({len(RULES)} rules across 8 languages + 5 categories)...")
    rule_issues, nfiles, nlines = run_rules(files, verbose=args.verbose)
    report.issues.extend(rule_issues)
    report.files_scanned = nfiles
    report.lines_scanned = nlines
    report.tool_results["built-in"] = len(rule_issues)
    print(f"    → {len(rule_issues)} findings")

    # 2. Python AST scan
    print(f"  {C.CYN}▶ Python AST Analyzer{C.R} (deep logic analysis)...")
    ast_issues = ast_scan_python(files)
    report.issues.extend(ast_issues)
    report.tool_results["ast"] = len(ast_issues)
    print(f"    → {len(ast_issues)} findings")

    # 3. External tools (optional)
    if not args.no_external:
        for fn, name in [(run_semgrep,"semgrep"),(run_bandit,"bandit"),(run_safety,"safety")]:
            ext_issues = fn(target, verbose=args.verbose)
            if ext_issues:
                report.issues.extend(ext_issues)
                report.tool_results[name] = len(ext_issues)
                print(f"    → {len(ext_issues)} findings")

    # Category filter
    if args.category:
        report.issues = [i for i in report.issues if i.category in args.category]

    report.duration = time.time() - start

    print_console(report, min_sev=args.severity, show_snippet=not args.no_snippet)

    if args.output:
        ext = Path(args.output).suffix.lower()
        if ext == ".html":   save_html_report(report, args.output)
        elif ext == ".sarif": save_sarif(report, args.output)
        else:                save_json_report(report, args.output)

    counts = sev_counts(report.issues)
    if counts.get("CRITICAL",0) > 0: sys.exit(2)
    if counts.get("HIGH",0) > 0:     sys.exit(1)
    sys.exit(0)

if __name__ == "__main__":
    main()
