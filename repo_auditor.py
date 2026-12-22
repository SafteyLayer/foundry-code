#!/usr/bin/env python3
import argparse
concurrent_futures_available = True
try:
    from concurrent.futures import ThreadPoolExecutor, as_completed
except ImportError:
    concurrent_futures_available = False

import json
import math
import os
import re
import urllib.request
import urllib.error

IGNORE_DIRS = {'.git', '__pycache__', '.venv', 'venv', 'node_modules', '.pythonlibs', '.cache', '.local', '.upm'}
IGNORE_EXTS = {'.db', '.sqlite', '.sqlite3', '.png', '.jpg', '.jpeg', '.gif', '.pdf', '.zip', '.tar', '.gz'}
MAX_FILE_SIZE = 250_000

PATTERNS = [
    {
        "name": "Google API Key",
        "regex": re.compile(r'\bAIza[0-9A-Za-z\-_]{35}\b'),
        "severity": "CRITICAL"
    },
    {
        "name": "OpenAI API Key",
        "regex": re.compile(r'\bsk-[a-zA-Z0-9]{20,}\b'),
        "severity": "CRITICAL"
    },
    {
        "name": "GitHub Personal Access Token",
        "regex": re.compile(r'\bghp_[a-zA-Z0-9]{36}\b'),
        "severity": "CRITICAL"
    },
    {
        "name": "AWS Access Key ID",
        "regex": re.compile(r'\bAKIA[0-9A-Z]{16}\b'),
        "severity": "CRITICAL"
    },
    {
        "name": "Ethereum Private Key",
        "regex": re.compile(r'\b0x[a-fA-F0-9]{64}\b'),
        "severity": "CRITICAL"
    },
    {
        "name": "Generic Bearer Token",
        "regex": re.compile(r'bearer\s+[a-zA-Z0-9_\-\.]{20,}', re.IGNORECASE),
        "severity": "HIGH"
    },
    {
        "name": "Hardcoded Password / Secret Assignment",
        "regex": re.compile(r'(?:password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*["\'][^"\']{4,}"\b', re.IGNORECASE),
        "severity": "HIGH"
    },
    {
        "name": "Unsafe Python Eval",
        "regex": re.compile(r'\beval\s*\('),
        "severity": "MEDIUM"
    },
    {
        "name": "Unsafe Python Exec",
        "regex": re.compile(r'\bexec\s*\('),
        "severity": "MEDIUM"
    },
    {
        "name": "Unsafe Pickle Loads",
        "regex": re.compile(r'\bpickle\.loads?\s*\('),
        "severity": "HIGH"
    },
    {
        "name": "Subprocess Shell True",
        "regex": re.compile(r'shell\s*=\s*True\b'),
        "severity": "MEDIUM"
    }
]

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    entropy = 0.0
    length = len(s)
    char_counts = {}
    for char in s:
        char_counts[char] = char_counts.get(char, 0) + 1
    for count in char_counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy

def mask_secret(matched_text: str) -> str:
    if len(matched_text) <= 4:
        return "****"
    return matched_text[:4] + "***"

def scan_content(content: str, source_name: str) -> list:
    findings = []
    lines = content.splitlines()
    
    # Regex to capture string literals in quotes
    string_literal_regex = re.compile(r'["\']([^"\']{20,})["\']')
    
    for line_idx, line in enumerate(lines, start=1):
        for pattern in PATTERNS:
            for match in pattern["regex"].finditer(line):
                full_match = match.group(0)
                masked = mask_secret(full_match)
                findings.append({
                    "severity": pattern["severity"],
                    "issue": pattern["name"],
                    "file": source_name,
                    "line": line_idx,
                    "match": masked
                })
                
        # High-Entropy Secret Candidate scanning on string literals
        for match in string_literal_regex.finditer(line):
            literal_content = match.group(1)
            
            # Ignore URLs and file paths
            if '://' in literal_content or '/' in literal_content or '\\' in literal_content or '.' in literal_content:
                continue
                
            if len(literal_content) >= 20:
                ent = shannon_entropy(literal_content)
                if ent >= 4.5:
                    severity = "MEDIUM" if ent >= 5.0 else "LOW"
                    masked = mask_secret(literal_content)
                    findings.append({
                        "severity": severity,
                        "issue": "High-Entropy Secret Candidate",
                        "file": source_name,
                        "line": line_idx,
                        "match": masked
                    })
                    
    return findings

def export_report(findings: list, summary: dict, output_path: str):
    ext = os.path.splitext(output_path)[1].lower()
    if ext == '.json':
        report_data = {
            "summary": summary,
            "findings": findings
        }
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2)
    elif ext == '.md':
        lines = []
        lines.append("# Security Audit Report\n")
        lines.append("## Summary")
        lines.append(f"- **Total Findings**: {summary.get('total', 0)}")
        for sev, count in summary.get('severity_counts', {}).items():
            lines.append(f"- **{sev}**: {count}")
        lines.append("\n## Findings")
        lines.append("| Severity | Issue | Location | Match |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for f in findings:
            location = f"{f['file']}:{f['line']}"
            lines.append(f"| {f['severity']} | {f['issue']} | {location} | `{f['match']}` |")
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write("\n".join(lines))
    else:
        # Default fallback to JSON if extension is unrecognized
        report_data = {
            "summary": summary,
            "findings": findings
        }
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2)

def should_ignore_dir(dirname: str) -> bool:
    if dirname in IGNORE_DIRS:
        return True
    if dirname.startswith('.'):
        return True
    return False

def audit_local(path: str) -> list:
    findings = []
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if not should_ignore_dir(d)]
        
        for file in files:
            ext = os.path.splitext(file)[1].lower()
            if ext in IGNORE_EXTS:
                continue
            
            file_path = os.path.join(root, file)
            try:
                if os.path.getsize(file_path) > MAX_FILE_SIZE:
                    continue
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                findings.extend(scan_content(content, file_path))
            except Exception:
                continue
    return findings

def fetch_file_content(owner: str, repo: str, filepath: str) -> str:
    url = f"https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{filepath}"
    req = urllib.request.Request(url, headers={"User-Agent": "SecurityAuditorCLI"})
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.read().decode('utf-8', errors='ignore')
    except Exception:
        return ""

def audit_github(repo_slug: str) -> list:
    parts = repo_slug.split('/')
    if len(parts) != 2:
        print(f"Error: Invalid repo format '{repo_slug}'. Expected owner/name.")
        return []
    
    owner, repo = parts
    api_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/HEAD?recursive=1"
    req = urllib.request.Request(api_url, headers={
        "User-Agent": "SecurityAuditorCLI",
        "Accept": "application/vnd.github+json"
    })
    
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            data = json.loads(response.read().decode('utf-8'))
    except Exception as e:
        print(f"Error connecting to GitHub API: {e}")
        return []
    
    tree = data.get("tree", [])
    files_to_fetch = []
    
    for item in tree:
        if item.get("type") != "blob":
            continue
        filepath = item.get("path", "")
        
        path_parts = filepath.split('/')
        ignored = False
        for part in path_parts[:-1]:
            if should_ignore_dir(part):
                ignored = True
                break
        if ignored:
            continue
        
        filename = path_parts[-1]
        ext = os.path.splitext(filename)[1].lower()
        if ext in IGNORE_EXTS:
            continue
            
        size = item.get("size", 0)
        if isinstance(size, int) and size > MAX_FILE_SIZE:
            continue
            
        files_to_fetch.append(filepath)
    
    findings = []
    
    def process_file(fp):
        content = fetch_file_content(owner, repo, fp)
        if content:
            return scan_content(content, fp)
        return []

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = {executor.submit(process_file, fp): fp for fp in files_to_fetch}
        for future in as_completed(futures):
            try:
                res = future.result()
                if res:
                    findings.extend(res)
            except Exception:
                pass
                
    return findings

def main():
    parser = argparse.ArgumentParser(description="Zero-dependency Python CLI security auditor.")
    parser.add_argument("--path", default=".", help="Local directory path to scan (default: current directory)")
    parser.add_argument("--repo", help="Public GitHub repository in owner/name format to scan")
    parser.add_argument("--output", help="Export findings and summary to filepath (.json or .md)")
    
    args = parser.parse_args()
    
    if args.repo:
        print(f"Auditing GitHub repository: {args.repo} ...")
        findings = audit_github(args.repo)
    else:
        print(f"Auditing local path: {args.path} ...")
        findings = audit_local(args.path)
        
    findings.sort(key=lambda x: (SEVERITY_ORDER.get(x["severity"], 99), x["file"], x["line"]))
    
    print("\n" + "="*85)
    print(f"{'SEVERITY':<10} | {'ISSUE':<35} | {'LOCATION':<25} | {'MATCH':<12}")
    print("="*85)
    
    if not findings:
        print("No security issues found!")
    else:
        for f in findings:
            location = f"{f['file']}:{f['line']}"
            if len(location) > 25:
                location = "..." + location[-22:]
            issue = f["issue"]
            if len(issue) > 35:
                issue = issue[:32] + "..."
            print(f"{f['severity']:<10} | {issue:<35} | {location:<25} | {f['match']:<12}")
            
    print("="*85)
    
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = f["severity"]
        if sev in severity_counts:
            severity_counts[sev] += 1
            
    summary_parts = [f"{sev}: {count}" for sev, count in severity_counts.items() if count > 0]
    summary_str = ", ".join(summary_parts) if summary_parts else "None"
    print(f"Summary total findings: {len(findings)} ({summary_str})")
    print("="*85)

    if args.output:
        summary_dict = {
            "total": len(findings),
            "severity_counts": severity_counts
        }
        export_report(findings, summary_dict, args.output)
        print(f"Report successfully exported to {args.output}")

if __name__ == "__main__":
    main()
