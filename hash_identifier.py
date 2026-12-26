
import argparse
import base64
import binascii
import re


# Raw hexadecimal hash formats
HASH_LENGTHS = {
    32: ["MD5", "MD4", "NTLM"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b-512"]
}


# Common password hash formats
PREFIX_RULES = [
    (
        "bcrypt",
        r"\$2[aby]\$(0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}"
    ),
    (
        "Argon2id",
        r"\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$"
        r"[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+"
    ),
    (
        "Argon2i",
        r"\$argon2i\$v=\d+\$m=\d+,t=\d+,p=\d+\$"
        r"[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+"
    ),
    (
        "SHA-256 crypt",
        r"\$5\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}"
        r"\$[./A-Za-z0-9]{43}"
    ),
    (
        "SHA-512 crypt",
        r"\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}"
        r"\$[./A-Za-z0-9]{86}"
    ),
    (
        "MD5 crypt",
        r"\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}"
    )
]


def is_hex(value: str) -> bool:
    """Check whether a string contains only hexadecimal characters."""

    if not value:
        return False

    valid_chars = "0123456789abcdefABCDEF"

    return all(char in valid_chars for char in value)


def is_base64(value: str) -> bool:
    """Check for a possible standard Base64 representation."""

    if not value or len(value) % 4 != 0:
        return False

    try:
        decoded = base64.b64decode(value, validate=True)
        encoded = base64.b64encode(decoded).decode("ascii")

        return encoded == value

    except (ValueError, binascii.Error):
        return False


def identify_hash(value: str) -> list[tuple[str, str, str]]:
    """Return possible hash formats, confidence levels and reasons."""

    value = value.strip()

    if not value:
        return []

    # Check structured password hash formats
    for algorithm, pattern in PREFIX_RULES:

        if re.fullmatch(pattern, value):

            return [
                (
                    algorithm,
                    "High",
                    "Matches the expected prefix and structure."
                )
            ]

    # Check raw hexadecimal hash formats
    if is_hex(value):

        length = len(value)

        if length in HASH_LENGTHS:

            return [
                (
                    algorithm,
                    "Medium",
                    f"Matches the expected length of {length} hex characters."
                )
                for algorithm in HASH_LENGTHS[length]
            ]

        return []

    # Check for possible JWT structure
    if re.fullmatch(
        r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*",
        value
    ):
        return [
            (
                "JWT-like string",
                "Low",
                "Matches a three-part token structure."
            )
        ]

    # Check possible Base64 representations
    if is_base64(value):

        return [
            (
                "Possible Base64 data",
                "Low",
                "Matches standard Base64 encoding."
            )
        ]

    # No supported format matched
    return []


def main() -> int:
    """Run the command-line interface."""

    parser = argparse.ArgumentParser(
        description="Identify possible hash algorithms."
    )

    parser.add_argument(
        "hash",
        nargs="?",
        help="Hash string to identify"
    )

    args = parser.parse_args()

    try:
        value = args.hash

        if value is None:
            value = input("Enter a hash: ")

    except (EOFError, KeyboardInterrupt):
        print("\nOperation cancelled.")
        return 1

    value = value.strip()

    results = identify_hash(value)

    print("\n--- Hash Identifier ---")
    print(f"Input length: {len(value)} characters")

    if not results:
        print("No supported format identified.")
        return 1

    print("\nPossible formats:\n")

    for algorithm, confidence, reason in results:

        print(f"Algorithm:  {algorithm}")
        print(f"Confidence: {confidence}")
        print(f"Reason:     {reason}")
        print("-" * 40)

    print("Note: Format matching cannot prove the original algorithm.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
