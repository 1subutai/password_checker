# Password Strength Checker

A small command-line tool written in Python that rates a password's strength and checks whether it has appeared in known data breaches, without ever sending the password anywhere.

## Features

- Length and character-variety analysis
- Entropy estimate (in bits)
- Detects weak patterns: common passwords, sequences (`abcd`, `1234`, `qwer`), repeated characters
- Breach check via the [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords) range API using **k-anonymity**
- No third-party dependencies (standard library only)

## How the breach check stays private

1. The password is hashed locally with SHA-1.
2. Only the **first 5 characters** of the hash are sent to the API.
3. The API returns all hash suffixes that share that prefix.
4. The tool compares the rest of the hash locally.

The password and its full hash never leave your machine.

## Requirements

- Python 3.8 or newer
- Internet connection (only for the breach check; not needed with `--offline`)

## Installation

```bash
git clone https://github.com/1subutai/password-strength-checker.git
cd password-strength-checker
```

No packages to install.

## Usage

Run the script and type a password at the hidden prompt (nothing is shown while typing):

```bash
python3 password_checker.py
```

On Windows, use `python` instead of `python3`.

### Options

| Option | Description |
|--------|-------------|
| `--offline` | Skip the breach check (no network request) |
| `--password "..."` | Pass the password as an argument (not recommended, it stays in shell history) |

### Examples

```bash
python3 password_checker.py             # hidden prompt (recommended)
python3 password_checker.py --offline   # strength analysis only
```

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Check completed, no breach found |
| `1` | Empty password |
| `2` | Password found in a known breach |

## Example output

```
Strength:  Weak  [#######-------------] 36/100
Entropy:   ~41 bit

Issues:
  - Sequential characters found (abcd, 1234, qwer...)
```

> Add your own terminal screenshot here.

## How scoring works

Score is based on `length * log2(charset size)`, then reduced for sequences and repeats, and capped for very short or very common passwords. It is an estimate, not a guarantee: a long random passphrase from a password manager is always the best choice.

## Ideas for improvement

- Load a larger wordlist (e.g. top 10k passwords) from a file
- Add unit tests with `pytest`
- Detect leetspeak substitutions (`p@ssw0rd`)
- Package it for `pip install`

## License

MIT