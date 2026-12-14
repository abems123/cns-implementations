"""Regression tests for the course worksheets and the command-line interface."""
import unittest
from importlib.util import find_spec

from cns_second import (
    DSA, KDC, RSA, DiffieHellman, ElGamal, MissingData, ModPower, PSSExample, RSAKeypair,
)
from start import calculate, parse, sheets


class Worksheets(unittest.TestCase):
    def test_slide_rsa_keys(self):
        self.assertEqual(RSAKeypair(p=17, q=11, e=7).solve(),
                         {"n": 187, "e": 7, "d": 23, "phi": 160})

    def test_slide_rsa_roundtrip(self):
        rsa = RSA(n=187, e=7, d=23, ciphertext=11)
        self.assertEqual(rsa.solve(), 88)
        self.assertEqual(rsa.encrypt(88), 11)
        for m in range(187):
            self.assertEqual(rsa.solve(rsa.encrypt(m)), m)
        self.assertEqual(rsa.solve(), 88)

    def test_missing_fields(self):
        model = RSA(n=187, ciphertext=0)
        self.assertEqual(model.missing(), ("d",))
        with self.assertRaises(MissingData) as exc:
            model.solve()
        self.assertEqual(exc.exception.fields, ("d",))
        model.d = 23
        self.assertEqual(model.solve(), 0)
        self.assertEqual(model.missing(), ())

    def test_key_parameters(self):
        for p, q, e in [(7, 7, 5), (9, 7, 5), (17, 11, 8), (17, 11, 160), (17, 11, True)]:
            with self.assertRaises(ValueError):
                RSAKeypair(p=p, q=q, e=e).solve()

    def test_number_range(self):
        for n, c in [(1, 0), (187, 187), (1000000, 0), (187, -1), (187, False)]:
            with self.assertRaises(ValueError):
                RSA(n=n, d=23).solve(c)

    def test_mod_power(self):
        self.assertEqual(ModPower(base=7, exponent=21, modulus=127).solve(), 108)
        self.assertEqual(ModPower(base=7, exponent=560, modulus=561).solve(), 1)

    def test_elgamal(self):
        model = ElGamal(q=19, alpha=10, x=5, ciphertext=(11, 5))
        self.assertEqual(model.encrypt(17, k=6), (11, 5))
        self.assertEqual(model.solve(), 17)
        for m in range(1, 19):
            self.assertEqual(model.solve(model.encrypt(m, k=m % 17 + 1)), m)

    def test_elgamal_missing(self):
        self.assertEqual(ElGamal(q=19, ciphertext=(11, 5)).missing(), ("x",))
        for pair in [(1,), (1, 2, 3), (0, 5), (11, 19), (11, 0)]:
            with self.assertRaises(ValueError):
                ElGamal(q=19, x=5).solve(pair)

    def test_agreement(self):
        for a in range(1, 22):
            for b in range(1, 22):
                data = DiffieHellman(q=23, alpha=5, a=a, b=b).solve()
                self.assertEqual(data["Alice"], data["Bob"])
                self.assertEqual(data["Alice"], pow(5, a * b, 23))

    def test_dsa(self):
        model = DSA(p=23, q=11, g=4, y=18, r=2, s=9, z=4)
        self.assertTrue(model.solve())
        model.z = 5
        self.assertFalse(model.solve())
        model.s = 0
        self.assertFalse(model.solve())

    def test_bad_public_group(self):
        with self.assertRaises(ValueError):
            DSA(p=23, q=11, g=5, y=18, r=2, s=9, z=4).solve()

    @unittest.skipUnless(find_spec("cryptography"), "optional cryptography package")
    def test_pss(self):
        self.assertTrue(PSSExample(message="Meet at 10:00.").solve())
        self.assertFalse(PSSExample(message="Meet at 10:00. ").solve())

    def test_kdc(self):
        self.assertEqual(KDC(users=10).solve(), {"pairwise": 45, "with_kdc": 10})

    def test_input_order(self):
        row = sheets()["rsa"]
        for args in [["c=11", "d=23", "n=187"], ["187 23 11"], ["d = 23, n=187,c = 11"]]:
            self.assertEqual(calculate("rsa", **parse(row, args)), 88)

    def test_incomplete_custom_input(self):
        row = sheets()["rsa"]
        for args in [["n=187", "c=11"], ["e=7"], ["n=187 d=23 d=22 c=11"], ["-1 0 0"]]:
            with self.assertRaises(ValueError):
                parse(row, args)

    def test_example_interfaces(self):
        for key, row in sheets().items():
            if key == "pss" and not find_spec("cryptography"):
                continue
            with self.subTest(topic=key):
                self.assertIsNotNone(calculate(key, **parse(row, [])))


if __name__ == "__main__":
    unittest.main()
