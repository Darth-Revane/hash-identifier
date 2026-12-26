# Hash Identifier

A lightweight Python command-line tool that identifies possible cryptographic hash algorithms by analyzing their length, character set, prefixes and structure.

## Features

- Length-based identification of hexadecimal hashes.
- Recognition of structured password hash formats.
- Multiple potential matches with confidence levels and explanations.
- Recognition of possible Base64 data and JWT-like strings.
- Interactive and command-line input modes.
- Offline execution with no third-party dependencies.

## Supported Algorithms

| Category | Supported algorithms |
|---|---|
| Raw hexadecimal | MD5, MD4, NTLM, SHA-1, SHA-2, SHA-3, RIPEMD-160, BLAKE2 |
| Password hashing | bcrypt, Argon2id, Argon2i |
| Unix password formats | MD5 crypt, SHA-256 crypt, SHA-512 crypt |

## Requirements

- Python 3.12 or later
- No external packages required

## Usage

Run with a command-line argument:

```bash
python hash_identifier.py 5d41402abc4b2a76b9719d911017c592
```

Alternatively, launch interactive mode:

```bash
python hash_identifier.py
```

## Testing

Run the automated unit tests:

```bash
python -m unittest -v
```

All 21 automated tests and four manual command-line tests passed during development.

## Limitations

Hash identification relies on recognizable patterns. Multiple algorithms may produce identical output lengths and character sets.

Confidence levels are qualitative estimates based on format characteristics. The tool does not crack passwords, recover original inputs, verify cryptographic authenticity or guarantee algorithm identification.

## Educational Objectives

- Understand cryptographic hash formats and their security applications.
- Implement input validation and pattern matching in Python.
- Develop and test a command-line security utility.
- Recognize the limitations of heuristic identification.

## Acknowledgments

This independent educational implementation was inspired by CarterPerez-dev's [Cybersecurity Projects — Hash Identifier](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/foundations/hash-identifier).

## Author

Harkirat Singh Bhatia