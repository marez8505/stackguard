"""
code_patterns.py
----------------
Patterns for detecting insecure coding practices (SAST-lite).
Inspired by Wiz Code's static analysis capability.

These catch common vulnerability classes:
  - Command injection
  - Dangerous deserialization
  - Insecure cryptography
  - SQL injection patterns
  - Path traversal
  - Debug/development backdoors
"""

import re

# Each entry: name, regex, severity, languages, description, cwe, remediation
CODE_PATTERNS = [

    # ── Command Injection ─────────────────────────────────────────────────
    {
        "name": "Python subprocess shell=True",
        "regex": re.compile(r"subprocess\.(call|run|Popen|check_output)\s*\(.*shell\s*=\s*True"),
        "severity": "HIGH",
        "languages": ["py"],
        "description": "subprocess with shell=True can allow shell injection if user input is passed.",
        "cwe": "CWE-78",
        "remediation": "Use shell=False and pass arguments as a list. Never pass user-controlled data to shell.",
    },
    {
        "name": "Python os.system() call",
        "regex": re.compile(r"\bos\.system\s*\("),
        "severity": "HIGH",
        "languages": ["py"],
        "description": "os.system() invokes a shell and is vulnerable to command injection.",
        "cwe": "CWE-78",
        "remediation": "Replace with subprocess.run() using a list of arguments and shell=False.",
    },
    {
        "name": "Python eval() usage",
        "regex": re.compile(r"\beval\s*\("),
        "severity": "CRITICAL",
        "languages": ["py"],
        "description": "eval() executes arbitrary Python code. Extremely dangerous with user input.",
        "cwe": "CWE-94",
        "remediation": "Avoid eval(). Use ast.literal_eval() for safe parsing of literals.",
    },
    {
        "name": "Python exec() usage",
        "regex": re.compile(r"\bexec\s*\("),
        "severity": "HIGH",
        "languages": ["py"],
        "description": "exec() executes arbitrary Python code.",
        "cwe": "CWE-94",
        "remediation": "Avoid exec(). Refactor logic to use standard control flow.",
    },
    # ── Dangerous Deserialization ─────────────────────────────────────────
    {
        "name": "Python pickle.loads()",
        "regex": re.compile(r"\bpickle\.(loads|load|Unpickler)\s*\("),
        "severity": "CRITICAL",
        "languages": ["py"],
        "description": "pickle.loads() can execute arbitrary code when loading untrusted data.",
        "cwe": "CWE-502",
        "remediation": "Use JSON or other safe serialization formats. Never unpickle untrusted data.",
    },
    {
        "name": "Python yaml.load() unsafe",
        "regex": re.compile(r"\byaml\.load\s*\((?!.*Loader\s*=\s*yaml\.Safe)"),
        "severity": "HIGH",
        "languages": ["py"],
        "description": "yaml.load() without SafeLoader can execute arbitrary Python via !!python/object tags.",
        "cwe": "CWE-502",
        "remediation": "Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader).",
    },
    # ── Insecure Cryptography ─────────────────────────────────────────────
    {
        "name": "MD5 hash usage",
        "regex": re.compile(r"""(?i)\b(?:hashlib\.md5|md5\s*\(|['""]md5['""])"""),
        "severity": "MEDIUM",
        "languages": ["py", "js", "ts", "java", "php"],
        "description": "MD5 is cryptographically broken. Do not use for security-sensitive hashing.",
        "cwe": "CWE-327",
        "remediation": "Use SHA-256 or SHA-3 for hashing. Use bcrypt/argon2 for passwords.",
    },
    {
        "name": "SHA-1 hash usage",
        "regex": re.compile(r"""(?i)\b(?:hashlib\.sha1|sha1\s*\(|['""]sha1['""])"""),
        "severity": "MEDIUM",
        "languages": ["py", "js", "ts", "java", "php"],
        "description": "SHA-1 is considered weak for security purposes.",
        "cwe": "CWE-327",
        "remediation": "Upgrade to SHA-256 or stronger.",
    },
    {
        "name": "Hardcoded encryption key",
        "regex": re.compile(
            r"""(?i)(?:key|secret|salt)\s*=\s*b?['""][a-zA-Z0-9+/=\-_]{8,}['""]"""
        ),
        "severity": "HIGH",
        "languages": ["py", "js", "ts"],
        "description": "Hardcoded cryptographic key or salt found.",
        "cwe": "CWE-321",
        "remediation": "Use a key derivation function with a random salt. Store keys in secure storage.",
    },
    # ── SQL Injection Patterns ────────────────────────────────────────────
    {
        "name": "Python raw SQL string formatting",
        "regex": re.compile(
            r"""(?i)(?:execute|executemany)\s*\(\s*['""].*%s.*['""].*%"""
        ),
        "severity": "HIGH",
        "languages": ["py"],
        "description": "String formatting used in SQL query. Possible SQL injection.",
        "cwe": "CWE-89",
        "remediation": "Use parameterized queries: cursor.execute('SELECT ? FROM t', (val,))",
    },
    {
        "name": "SQL string concatenation",
        "regex": re.compile(
            r"""(?i)(?:SELECT|INSERT|UPDATE|DELETE|WHERE).*\+\s*(?:request|user|input|param|query)"""
        ),
        "severity": "HIGH",
        "languages": ["py", "js", "ts", "php", "java"],
        "description": "SQL query built with string concatenation and apparent user input.",
        "cwe": "CWE-89",
        "remediation": "Use prepared statements and parameterized queries.",
    },
    # ── Path Traversal ────────────────────────────────────────────────────
    {
        "name": "Python open() with user input",
        "regex": re.compile(r"""\bopen\s*\(\s*(?:request|user|input|param|path)"""),
        "severity": "MEDIUM",
        "languages": ["py"],
        "description": "File open with what appears to be user-controlled path. May allow path traversal.",
        "cwe": "CWE-22",
        "remediation": "Validate and sanitize file paths. Use os.path.abspath() and check against allowed base directory.",
    },
    # ── Debug / Backdoor ──────────────────────────────────────────────────
    {
        "name": "Debug mode enabled",
        "regex": re.compile(r"""(?i)debug\s*=\s*True"""),
        "severity": "MEDIUM",
        "languages": ["py", "js", "ts"],
        "description": "Debug mode is enabled. May expose stack traces and internal details.",
        "cwe": "CWE-489",
        "remediation": "Set DEBUG=False in production. Use environment variables for mode switching.",
    },
    {
        "name": "TODO/FIXME security note",
        "regex": re.compile(r"""(?i)#\s*(?:TODO|FIXME|HACK|XXX).{0,30}(?:auth|security|password|token|key|secret|bypass)"""),
        "severity": "LOW",
        "languages": ["py", "js", "ts", "sh", "bash"],
        "description": "Security-related TODO/FIXME comment found. Unresolved security debt.",
        "cwe": "CWE-546",
        "remediation": "Resolve security TODOs before merging to production branches.",
    },
    # ── JavaScript/TypeScript ─────────────────────────────────────────────
    {
        "name": "JavaScript innerHTML assignment",
        "regex": re.compile(r"""\.innerHTML\s*=\s*(?!['"`])"""),
        "severity": "HIGH",
        "languages": ["js", "ts", "html"],
        "description": "innerHTML assignment with variable. Possible XSS vulnerability.",
        "cwe": "CWE-79",
        "remediation": "Use textContent or DOMPurify to sanitize HTML before inserting.",
    },
    {
        "name": "JavaScript document.write()",
        "regex": re.compile(r"""\bdocument\.write\s*\("""),
        "severity": "MEDIUM",
        "languages": ["js", "ts", "html"],
        "description": "document.write() can lead to XSS with user-controlled data.",
        "cwe": "CWE-79",
        "remediation": "Avoid document.write(). Use DOM manipulation methods instead.",
    },
    # ── Shell Scripts ─────────────────────────────────────────────────────
    {
        "name": "Shell curl piped to bash",
        "regex": re.compile(r"""curl\s+.*\|\s*(?:bash|sh|zsh)"""),
        "severity": "HIGH",
        "languages": ["sh", "bash"],
        "description": "Downloading and executing remote code. Supply-chain attack risk.",
        "cwe": "CWE-494",
        "remediation": "Download script first, inspect it, then run it. Verify checksums.",
    },
    {
        "name": "Bash unquoted variable expansion",
        "regex": re.compile(r"""\$[A-Za-z_][A-Za-z0-9_]*[^'"}\s]"""),
        "severity": "LOW",
        "languages": ["sh", "bash"],
        "description": "Unquoted variable expansion. May cause word splitting or glob expansion issues.",
        "cwe": "CWE-78",
        "remediation": 'Quote variables: "$VAR" instead of $VAR.',
    },
]
