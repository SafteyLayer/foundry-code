# Security Audit Report

## Summary
- **Total Findings**: 13
- **CRITICAL**: 0
- **HIGH**: 0
- **MEDIUM**: 5
- **LOW**: 8

## Findings
| Severity | Issue | Location | Match |
| :--- | :--- | :--- | :--- |
| MEDIUM | Unsafe Python Eval | ./tests/test_runtime_isolation.py:769 | `eval***` |
| MEDIUM | Unsafe Python Eval | ./tests/test_runtime_isolation.py:776 | `eval***` |
| MEDIUM | Unsafe Python Eval | ./tests/test_runtime_isolation.py:792 | `eval***` |
| MEDIUM | Unsafe Python Eval | ./tests/test_runtime_isolation.py:804 | `eval***` |
| MEDIUM | Unsafe Python Eval | ./tests/test_runtime_isolation.py:807 | `eval***` |
| LOW | High-Entropy Secret Candidate | ./guard_runner.py:134 | `BLOC***` |
| LOW | High-Entropy Secret Candidate | ./guard_runner.py:207 | `BLOC***` |
| LOW | High-Entropy Secret Candidate | ./guard_runner.py:263 | `BLOC***` |
| LOW | High-Entropy Secret Candidate | ./guard_runner.py:340 | `BLOC***` |
| LOW | High-Entropy Secret Candidate | ./main.py:412 | `SELE***` |
| LOW | High-Entropy Secret Candidate | ./main.py:480 | `Show***` |
| LOW | High-Entropy Secret Candidate | ./main.py:2107 | `the ***` |
| LOW | High-Entropy Secret Candidate | ./run_pipeline.py:59 | `[PIP***` |