import unittest
from vault import encrypt, decrypt

DATA, PASSWORD = b"secret marks list", "demo-pass-123"

class VaultTests(unittest.TestCase):
    def test_correct_password_restores_file(self):
        self.assertEqual(decrypt(encrypt(DATA, PASSWORD), PASSWORD), DATA)

    def test_content_is_hidden(self):
        self.assertNotIn(DATA, encrypt(DATA, PASSWORD))

    def test_wrong_password_fails(self):
        with self.assertRaises(ValueError):
            decrypt(encrypt(DATA, PASSWORD), "wrong")

    def test_changed_file_fails(self):
        blob = bytearray(encrypt(DATA, PASSWORD))
        blob[-1] ^= 1
        with self.assertRaises(ValueError):
            decrypt(bytes(blob), PASSWORD)

    def test_same_file_encrypts_differently(self):
        self.assertNotEqual(encrypt(DATA, PASSWORD), encrypt(DATA, PASSWORD))

if __name__ == "__main__":
    unittest.main(verbosity=2)
