# axios-supply-chain-checker

A small Python CLI that scans a repository for suspicious npm package and version indicators.

## What It Checks

- Direct dependency declarations in `package.json`
- Nested dependency entries in `package-lock.json`
- Package entries in `pnpm-lock.yaml`
- Package entries in `yarn.lock`
- Workflow, shell, Docker, YAML, and text files for IOC text matches

Current indicators checked by the script:

- `axios@1.14.1`
- `axios@0.30.4`
- `plain-crypto-js@4.2.1`

## Requirements

- Python 3.9+
- GitHub CLI (`gh`) if you want to scan a remote GitHub repository

## Installation

Install locally with:

```bash
python3 -m pip install .
```

This project has no third-party Python runtime dependencies.

## Usage

Scan a local repository:

```bash
python3 axios-supply-chain-check.py /path/to/local/repo
```

Scan a GitHub repository:

```bash
python3 axios-supply-chain-check.py owner/repo
```

Scan a GitHub repository at a specific branch or tag:

```bash
python3 axios-supply-chain-check.py owner/repo --ref main
```

Scan from a GitHub URL:

```bash
python3 axios-supply-chain-check.py https://github.com/owner/repo
```

Keep the temporary clone directory after scanning:

```bash
python3 axios-supply-chain-check.py owner/repo --keep-clone
```

## Output

The script prints matching findings and a final summary like:

```text
Findings:
- [suspicious_dependency] package.json :: dependencies: axios -> 1.14.1

Summary: 1 suspicious hit(s), 0 watch hit(s)
```

## Exit Codes

- `0`: no suspicious hits found
- `1`: one or more suspicious hits found
- `2`: invalid input or cloning/setup failure

## Notes

- Remote GitHub scans use `gh repo clone -- --depth 1`
- Large text files over 2 MB are skipped
- Common generated directories such as `.git`, `node_modules`, `dist`, and `build` are skipped
