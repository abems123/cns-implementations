"""Standard AES and DES vectors plus synthetic examples checked with OpenSSL."""

from importlib.util import find_spec
import unittest

from cns_first import AES, DES, DoubleAES


@unittest.skipUnless(find_spec("cryptography"), "install requirements.txt for block ciphers")
class BlockTests(unittest.TestCase):
    def test_aes_ecb(self):
        message = bytes.fromhex("00112233445566778899aabbccddeeff")
        for size, expected in [
            (16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
            (32, "8ea2b7ca516745bfeafc49904b496089"),
        ]:
            model = AES(key=bytes(range(size)), mode="ECB")
            self.assertEqual(model.encrypt(message).hex(), expected)
            self.assertEqual(model.solve(bytes.fromhex(expected)), message)

    def test_ctr_starts_at_one_and_handles_partial_blocks(self):
        model = AES(key=bytes(range(16)), nonce=bytes(range(8)))
        ciphertext = bytes.fromhex("587cabedef753623b6e781fe6349d9366e64b3")
        self.assertEqual(model.solve(ciphertext), b"Hello from Antwerp!")
        self.assertEqual(model.encrypt(b"Hello from Antwerp!"), ciphertext)
        self.assertEqual(model.solve(b""), b"")

    def test_ctr_custom_initial_value(self):
        model = AES(
            key=bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
            nonce=bytes.fromhex("f0f1f2f3f4f5f6f7"), initial_value=0xf8f9fafbfcfdfeff,
        )
        ciphertext = bytes.fromhex("874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff")
        message = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
        self.assertEqual(model.solve(ciphertext), message)
        zero = AES(key=bytes(16), nonce=bytes(8), initial_value=0)
        self.assertEqual(zero.encrypt(bytes(16)).hex(), "66e94bd4ef8a2c3b884cfa59ca342b2e")

    def test_ctr_wrap(self):
        model = AES(key=bytes(16), nonce=bytes(8), initial_value=2**64 - 1)
        self.assertEqual(len(model.encrypt(bytes(16))), 16)
        with self.assertRaisesRegex(ValueError, "wrap"):
            model.solve(bytes(17))

    def test_double_aes_keys_in_encryption_order(self):
        model = DoubleAES(key1=bytes(range(16)), key2=bytes(range(16, 32)))
        message = bytes.fromhex("00112233445566778899aabbccddeeff")
        ciphertext = bytes.fromhex("d023a62bdf5c1676ac4325600b2c4e86")
        self.assertEqual(model.encrypt(message), ciphertext)
        self.assertEqual(model.solve(ciphertext), message)

    def test_des_modes(self):
        model = DES(key=bytes.fromhex("133457799bbcdff1"))
        self.assertEqual(model.solve(bytes.fromhex("85e813540f0ab405")).hex(), "0123456789abcdef")
        cbc = DES(key=b"12345678", mode="CBC", iv=b"abcdefgh")
        self.assertEqual(cbc.solve(bytes.fromhex("ff781f64d4d80015")), b"CNS demo")

    def test_pkcs7_once_and_batch(self):
        for model, size in [
            (AES(mode="ECB", key=bytes(16), pkcs7=True), 16),
            (DoubleAES(key1=bytes(range(16)), key2=bytes(16), pkcs7=True), 16),
            (DES(key=b"12345678", pkcs7=True), 8),
        ]:
            messages = [b"", b"xyz", b"x" * size, b"a" * (size + 1)]
            ciphertexts = [model.encrypt(m) for m in messages]
            self.assertEqual([len(c) for c in ciphertexts], [size, size, size * 2, size * 2])
            self.assertEqual(model.solve(ciphertexts), messages)
            with self.assertRaises(ValueError):
                model.solve(b"")

    def test_padding_is_never_guessed(self):
        model = DES(key=b"12345678")
        data = model.encrypt(b"abcdefg\x00")
        self.assertEqual(model.solve(data), b"abcdefg\x00")
        model.pkcs7 = True
        with self.assertRaises(ValueError):
            model.solve(data)

    def test_reject_inconsistent_parameters(self):
        for model in [
            AES(key=bytes(15), nonce=bytes(8)), AES(key=bytes(16), nonce=bytes(9)),
            AES(key=bytes(16), nonce=bytes(8), mode="ECB"),
            AES(key=bytes(16), nonce=bytes(8), pkcs7=True),
            DES(key=b"1234567"), DES(key=b"12345678", iv=b"12345678"),
            DES(key=b"12345678", mode="CBC", iv=b"abc"), AES(mode="abc"), DES(mode="abc"),
        ]:
            with self.assertRaises(ValueError):
                model.solve(bytes(16))
        with self.assertRaisesRegex(ValueError, "multiple of 16"):
            AES(key=bytes(16), mode="ECB").solve(b"abc")
        with self.assertRaisesRegex(TypeError, "fromhex"):
            AES(key="00" * 16, nonce=bytes(8)).solve(bytes(8))
