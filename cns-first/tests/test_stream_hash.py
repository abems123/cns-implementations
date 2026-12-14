"""Public inputs, synthetic messages and independent Salsa20 results."""

import unittest

from cns_first import BetterHash, MissingData, Replanting, SHA256, Salsa20, canonical_json


class StreamTests(unittest.TestCase):
    def test_seeded_classroom_cipher(self):
        message = b"Hello from Antwerp!"
        ciphertext = bytes.fromhex("c1ecc9194f650bf60eec745380a0c255377b96")
        model = Replanting(seed=42)
        self.assertEqual(model.encrypt(message), ciphertext)
        self.assertEqual(model.solve(ciphertext), message)
        self.assertEqual(Replanting(seed=0).solve(b""), b"")
        for bad in [True, -1, 2**31, "42"]:
            with self.assertRaises(ValueError):
                Replanting(seed=bad).solve(ciphertext)

    def test_salsa20_known_block(self):
        expected = bytes.fromhex(
            "9a97f65b9b4c721b960a672145fca8d4e32e67f9111ea979ce9c4826806aeee6"
            "3de9c0da2bd7f91ebcb2639bf989c6251b29bf38d39a9bdce7c55f4b2ac12a39"
        )
        self.assertEqual(Salsa20(key=bytes(32), nonce=bytes(8)).solve(expected), bytes(64))

    def test_salsa20_slide_54_16_byte_key(self):
        model = Salsa20(
            key=bytes.fromhex("4ff69c8e1e610aa5c72875cd8c7c69c8"),
            nonce=bytes.fromhex("341f8a2905ca7af8"), position=17,
        )
        self.assertEqual(model.initial_state(), (
            0x61707865, 0x8e9cf64f, 0xa50a611e, 0xcd7528c7,
            0xc8697c8c, 0x3120646e, 0x298a1f34, 0xf87aca05,
            0x00000011, 0, 0x79622d36, 0x8e9cf64f,
            0xa50a611e, 0xcd7528c7, 0xc8697c8c, 0x6b206574,
        ))
        ciphertext = bytes.fromhex("631db70e8e606d470a05273cf94e43c1db2e1e")
        self.assertEqual(model.solve(ciphertext), b"Hello from Antwerp!")

    def test_salsa20_partial_block_with_counter_carry(self):
        key, nonce, message = bytes(range(32)), bytes(range(8)), bytes(range(139))
        model = Salsa20(key=key, nonce=nonce, position=2**32 - 1)
        encrypted = model.encrypt(message)
        self.assertEqual(model.solve(encrypted), message)
        tail = Salsa20(key=key, nonce=nonce, position=2**32)
        self.assertEqual(tail.solve(encrypted[64:]), message[64:])
        self.assertEqual(tail.initial_state()[8:10], (0, 1))

    def test_salsa20_validation(self):
        model = Salsa20(key=bytes(32), nonce=bytes(8), position=2**64 - 1)
        self.assertEqual(len(model.solve(bytes(64))), 64)
        with self.assertRaisesRegex(ValueError, "wrap"):
            model.solve(bytes(65))
        with self.assertRaises(MissingData):
            Salsa20(key=bytes(16)).initial_state()
        for key, nonce, pos in [(24, 8, 0), (16, 12, 0), (16, 8, -1), (32, 8, 2**64)]:
            with self.assertRaises(ValueError):
                Salsa20(key=bytes(key), nonce=bytes(nonce), position=pos).solve(b"")


class HashTests(unittest.TestCase):
    def test_sha256(self):
        model = SHA256(message="abc")
        expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        self.assertEqual(model.solve(), expected)
        self.assertTrue(model.verify(expected.upper()))
        self.assertFalse(model.verify(expected, "abcd"))
        self.assertEqual(model.solve(b"abc"), expected)
        self.assertEqual(model.solve(), expected)
        self.assertFalse(model.verify("00"))

    def test_better_hash(self):
        for text, expected in [("", ""), ("abc", "382b59"), ("CNS", "405673"),
                               ("hello", "bfd1e54872"), ("Test 📝", "a4c0f3b01d1ebf52b4")]:
            model = BetterHash(message=text)
            self.assertEqual(model.solve(), expected)
            self.assertTrue(model.verify(expected, text.encode()))

    def test_bad_hex_or_message(self):
        model = BetterHash(message="CNS")
        for expected in ["AAA", "0x70", "xx"]:
            with self.assertRaises(ValueError):
                model.verify(expected)
        with self.assertRaises(TypeError):
            SHA256().solve(123)

    def test_json_conventions(self):
        left = {"a": [1, True, None], "b": "café"}
        right = {"b": "café", "a": [1, True, None]}
        self.assertEqual(canonical_json(left), b'{"a":[1,true,null],"b":"caf\\u00e9"}')
        self.assertEqual(SHA256().solve(canonical_json(left)), SHA256().solve(canonical_json(right)))
        with self.assertRaises(ValueError):
            canonical_json({"x": float("nan")})
