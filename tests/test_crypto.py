import base64
import unittest

from nuist_vpn.crypto import aes_128_cbc_encrypt, encrypt_enlink_password, pkcs7_pad


class CryptoTests(unittest.TestCase):
    def test_nist_sp800_38a_aes_128_cbc_vector(self) -> None:
        # NIST SP 800-38A F.2.1 CBC-AES128.Encrypt (first 2 blocks)
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex(
            "6bc1bee22e409f96e93d7e117393172a"
            "ae2d8a571e03ac9c9eb76fac45af8e51"
        )
        expected_first_two_blocks = bytes.fromhex(
            "7649abac8119b246cee98e9b12e9197d"
            "5086cb9b507219ee95db113a917678b2"
        )
        # aes_128_cbc_encrypt appends one PKCS#7 block because len(plaintext) == 32
        ciphertext = aes_128_cbc_encrypt(plaintext, key, iv)
        self.assertEqual(len(ciphertext), 48)
        self.assertEqual(ciphertext[:32], expected_first_two_blocks)

    def test_pkcs7_padding_lengths(self) -> None:
        self.assertEqual(pkcs7_pad(b""), bytes([16] * 16))
        self.assertEqual(pkcs7_pad(b"abc"), b"abc" + bytes([13] * 13))
        self.assertEqual(pkcs7_pad(b"0123456789abcdef"), b"0123456789abcdef" + bytes([16] * 16))

    def test_enlink_password_uses_reversed_key_as_iv(self) -> None:
        key_str = "0123456789abcdef"
        expected = base64.b64encode(
            aes_128_cbc_encrypt(b"hunter2", key_str.encode("utf-8"), key_str[::-1].encode("utf-8"))
        ).decode("ascii")
        self.assertEqual(encrypt_enlink_password("hunter2", key_str), expected)
        self.assertEqual(len(base64.b64decode(expected)), 16)

    def test_rejects_non_16_byte_key(self) -> None:
        with self.assertRaisesRegex(ValueError, "16"):
            encrypt_enlink_password("secret", "short-key")
