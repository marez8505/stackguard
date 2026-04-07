"""
example_bad.py — Intentionally vulnerable code for StackGuard demo
===================================================================
This file contains deliberate security issues for testing the
CodeScanner. DO NOT use any of these patterns in real code.

This is a teaching file — each issue is annotated with what's wrong.
"""

import subprocess
import pickle
import os
import yaml
import hashlib

# ── SECRETS ──────────────────────────────────────────────────────────────────

# BAD: Hardcoded AWS credentials
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# BAD: Hardcoded database connection string
DATABASE_URL = "postgresql://admin:SuperSecret123@prod-db.example.com:5432/mydb"

# BAD: Hardcoded API key
api_key = "some_api_key_value_that_is_quite_long_here_1234"

# BAD: Hardcoded password
password = "MyHardcodedPassword123!"

# ── INSECURE CODE PATTERNS ────────────────────────────────────────────────────

def run_user_command(user_input):
    # BAD: shell=True with user-controlled input = command injection
    result = subprocess.run(f"echo {user_input}", shell=True, capture_output=True)
    return result.stdout

def execute_os_command(cmd):
    # BAD: os.system is vulnerable to injection
    os.system(cmd)

def eval_expression(expr):
    # BAD: eval() executes arbitrary Python code
    return eval(expr)

def load_user_data(data_bytes):
    # BAD: pickle.loads on untrusted data = remote code execution
    return pickle.loads(data_bytes)

def parse_yaml_unsafe(yaml_string):
    # BAD: yaml.load without SafeLoader can execute code
    return yaml.load(yaml_string)

def hash_password_bad(password):
    # BAD: MD5 is cryptographically broken
    return hashlib.md5(password.encode()).hexdigest()

def open_user_file(request_path):
    # BAD: Path traversal risk
    with open(request_path, 'r') as f:
        return f.read()

def build_query(user_id):
    # BAD: SQL injection via string formatting
    query = "SELECT * FROM users WHERE id = " + user_id
    return query

# DEBUG MODE — never leave this True in production
DEBUG = True
