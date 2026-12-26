
import unittest

from hash_identifier import is_hex, is_base64, identify_hash


class TestHexValidation(unittest.TestCase):

    def test_valid_hex(self):
        self.assertTrue(is_hex("abc123"))

    def test_uppercase_hex(self):
        self.assertTrue(is_hex("ABC123"))

    def test_invalid_hex(self):
        self.assertFalse(is_hex("xyz123"))

    def test_empty_input(self):
        self.assertFalse(is_hex(""))

    def test_special_characters(self):
        self.assertFalse(is_hex("abc@123"))


class TestHashIdentification(unittest.TestCase):

    def get_algorithms(self, value):
        return [result[0] for result in identify_hash(value)]

    def test_md5(self):
        value = "5d41402abc4b2a76b9719d911017c592"
        results = self.get_algorithms(value)

        self.assertIn("MD5", results)
        self.assertIn("NTLM", results)
        self.assertIn("MD4", results)

    def test_sha1(self):
        self.assertIn("SHA-1", self.get_algorithms("a" * 40))

    def test_sha224(self):
        self.assertIn("SHA-224", self.get_algorithms("a" * 56))

    def test_sha256(self):
        self.assertIn("SHA-256", self.get_algorithms("a" * 64))

    def test_sha384(self):
        self.assertIn("SHA-384", self.get_algorithms("a" * 96))

    def test_sha512(self):
        self.assertIn("SHA-512", self.get_algorithms("a" * 128))

    def test_bcrypt(self):
        value = "$2b$12$" + "A" * 53
        self.assertIn("bcrypt", self.get_algorithms(value))

    def test_invalid_bcrypt(self):
        self.assertEqual(identify_hash("$2b$12$invalid"), [])

    def test_argon2id(self):
        value = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$YWJjZA"
        self.assertIn("Argon2id", self.get_algorithms(value))

    def test_base64(self):
        self.assertTrue(is_base64("aGVsbG8="))

    def test_base64_identification(self):
        self.assertIn(
            "Possible Base64 data",
            self.get_algorithms("aGVsbG8=")
        )

    def test_jwt_like_string(self):
        value = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"
        self.assertIn("JWT-like string", self.get_algorithms(value))

    def test_unsupported_length(self):
        self.assertEqual(identify_hash("abc123"), [])

    def test_empty_input(self):
        self.assertEqual(identify_hash(""), [])

    def test_invalid_input(self):
        self.assertEqual(identify_hash("@@@!!!"), [])

    def test_surrounding_whitespace(self):
        value = "  " + "a" * 64 + "  "
        self.assertIn("SHA-256", self.get_algorithms(value))


if __name__ == "__main__":
    unittest.main()
