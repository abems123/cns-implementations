import unittest

from cns_second.study_models import RSA, ElGamal, DSA, DiffieHellman, Hash, HMAC


class StudyModelsTests(unittest.TestCase):
    def test_rsa(self):
        self.assertEqual(RSA(3233, 17, message=65).solve(), 2790)
        self.assertEqual(RSA(3233, 17, d=2753, ciphertext=2790).solve(), 65)

    def test_rsa_requires_private_key(self):
        with self.assertRaisesRegex(ValueError, "d"):
            RSA(3233, 17, ciphertext=2790).solve()

    def test_rsa_ambiguous_operation(self):
        with self.assertRaises(ValueError):
            RSA(3233, 17, message=65, ciphertext=2790).solve()

    def test_elgamal(self):
        self.assertEqual(ElGamal(23, 5, y=8, k=3, message=7).solve(), (10, 19))
        self.assertEqual(ElGamal(23, 5, x=6, ciphertext=(10, 19)).solve(), 7)

    def test_dsa(self):
        self.assertTrue(DSA(23, 11, 4, 18, 8, 5, 6).solve())
        self.assertFalse(DSA(23, 11, 4, 18, 9, 5, 6).solve())
        self.assertFalse(DSA(23, 11, 4, 18, 8, 0, 6).solve())

    def test_dh(self):
        a = DiffieHellman(23, 5, 3)
        b = DiffieHellman(23, 5, 6)
        a.peer_public = b.public_key()
        b.peer_public = a.public_key()
        self.assertEqual(a.solve(), b.solve())
        self.assertEqual(a.solve(), 6)

    def test_hash(self):
        digest = Hash("abc").solve()
        self.assertEqual(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertTrue(Hash("abc", expected=digest).solve())
        self.assertFalse(Hash("abcd", expected=digest).solve())

    def test_hmac(self):
        tag = HMAC(bytes.fromhex("0b" * 20), "Hi There").solve()
        self.assertEqual(tag, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        self.assertTrue(HMAC(bytes.fromhex("0b" * 20), "Hi There", expected=tag).solve())
        self.assertFalse(HMAC(b"wrong", "Hi There", expected=tag).solve())


if __name__ == "__main__":
    unittest.main()
