# Lockfile Supply Chain Diff Guard ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Lockfile Supply Chain Diff Guard Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/lockfile-supply-chain-diff-guard/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/lockfile-supply-chain-diff-guard?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/lockfile-supply-chain-diff-guard/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Lockfile Supply Chain Diff Guard** is a production-ready developer tool and connector: Compares package-lock.json, poetry.lock, and requirements.txt diffs to detect typosquatting packages, unexpected registry URLs, postinstall scripts, and major version jumps.

---

## 🚀 Problem Statement

Autonomous coding agents resolving build errors often install hallucinated or typosquatted dependencies, unpinned packages, or third-party registry URLs with malicious postinstall scripts.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Pair["Before & After Lockfiles"] --> Parse["Format-Aware Parser (npm/poetry/pip)"]
    Parse --> Diff["Package Delta Extractor"]
    Diff --> Typo["Damerau-Levenshtein Typosquat Guard"]
    Diff --> Reg["Registry URL & Script Auditor"]
    Diff --> Ver["Major Bump & Integrity Check"]
    Typo --> Rep["LockfileDiffAuditReport"]
    Reg --> Rep
    Ver --> Rep
```

---

## 📊 Performance Benchmarks

| Metric | Git Diff Review | Version-Only Checker | Lockfile Supply-Chain Guard | Improvement |
|---|---|---|---|---|
| Typosquatting Catch | Visual eyeball only | None | Edit distance <= 2 vs popular catalog | **Catches reqeusts/lodahs** |
| Lifecycle Script Risk | Buried in 5k-line JSON | Ignored | Flags preinstall/postinstall scripts | **Blocks RCE hooks** |
| Registry Tampering | Unnoticed `resolved` URL | Host ignored | Enforces registry allowlist + HTTPS | **Stops dependency confusion** |

---

## 🛠️ Installation & Quickstart

```bash
pip install lockfile_supply_chain_diff_guard
```

### Python API

```python
from lockfile_supply_chain_diff_guard import audit_lockfile_diff

before = "requests==2.31.0\n"
after = "requests==2.31.0\nreqeusts==2.31.0\n"
report = audit_lockfile_diff("requirements.txt", before, after)
print(report.safe, [f.code for f in report.findings])
```

### CLI Usage

```bash
lockfile-supply-chain-diff-guard --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
