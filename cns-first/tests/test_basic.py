"""The public API, binary input and independent classical cipher examples."""

import unittest
from string import ascii_uppercase as ABC

from cns_first import (
    AES, DES, DoubleAES, EnigmaMachine, MissingData, Replanting, SHA256, Salsa20,
    Substitution, Vigenere, XOR, bits_to_bytes,
)

ALPHABET = "QWERTYUIOPASDFGHJKLZXCVBNM"
ROTORS = (ALPHABET, ABC[::-1], ABC[3:] + ABC[:3])


class InterfaceTests(unittest.TestCase):
    def test_partial_inputs(self):
        for model, fields in [
            (XOR(), ("key", "ciphertext")),
            (Substitution(), ("alphabet", "ciphertext")),
            (EnigmaMachine(), ("rotors", "ciphertext")),
            (Replanting(), ("seed", "ciphertext")),
            (Salsa20(), ("key", "nonce", "ciphertext")),
            (AES(), ("key", "nonce", "ciphertext")),
            (AES(mode="ECB"), ("key", "ciphertext")),
            (DoubleAES(), ("key1", "key2", "ciphertext")),
            (DES(mode="CBC"), ("key", "iv", "ciphertext")),
            (SHA256(), ("message",)),
        ]:
            with self.subTest(model=type(model).__name__):
                self.assertEqual(model.missing(), fields)
                with self.assertRaises(MissingData) as error:
                    model.solve()
                self.assertEqual(error.exception.fields, fields)

    def test_inline_stored_and_batch(self):
        model = Vigenere(ciphertext="Lxfopv")
        self.assertEqual(model.missing(), ("key",))
        model.key = "LEMON"
        self.assertEqual(model.missing(), ())
        self.assertEqual(model.solve(), "Attack")
        self.assertEqual(model.solve("LXFOPV EF RNHR!"), "ATTACK AT DAWN!")
        self.assertEqual(model.solve(["Lxfopv", "LXFOPV"]), ["Attack", "ATTACK"])
        self.assertEqual(model.solve(), "Attack")
        model.ciphertext = ("Lxfopv", "")
        self.assertEqual(model.solve(), ["Attack", ""])

    def test_missing_fields_respect_inline_argument(self):
        with self.assertRaises(MissingData) as error:
            AES().solve(b"")
        self.assertEqual(error.exception.fields, ("key", "nonce"))
        with self.assertRaises(MissingData) as error:
            XOR().encrypt(b"abc")
        self.assertEqual(error.exception.fields, ("key",))

    def test_batch_points_to_invalid_item(self):
        with self.assertRaisesRegex(ValueError, r"ciphertext\[1\]"):
            XOR(key="1").solve(["111", "2"])
        with self.assertRaisesRegex(TypeError, r"ciphertext\[1\]"):
            Vigenere(key="a").solve(["abc", b"xyz"])

    def test_default_repr_omits_contents(self):
        self.assertNotIn("EXAMPLE", repr(Vigenere(key="EXAMPLE")))
        self.assertNotIn("EXAMPLE", repr(SHA256(message="EXAMPLE")))


class ClassicalTests(unittest.TestCase):
    def test_bit_xor_leading_zero_and_partial_key(self):
        model = XOR(key="1 01", ciphertext="110011")
        self.assertEqual(model.solve(), "011110")
        self.assertEqual(model.solve("11\n00"), "0111")
        self.assertEqual(model.solve(""), "")
        self.assertEqual(bits_to_bytes("00000000 01000001"), b"\x00A")
        self.assertEqual(bits_to_bytes(model.solve("11110101 10010101 00111110")), b"CNS")

    def test_byte_xor(self):
        self.assertEqual(XOR(key=b"\xff\x00").solve(b"\x80\x01\xff"), b"\x7f\x01\x00")

    def test_reject_bad_bits_and_keys(self):
        for key in ["", " ", "12", b""]:
            with self.assertRaises(ValueError):
                XOR(key=key).solve("01")
        with self.assertRaises(TypeError):
            XOR(key=b"a").solve("101")
        for value in ["1001", "1111111x"]:
            with self.assertRaises(ValueError):
                bits_to_bytes(value)

    def test_supplied_alphabet(self):
        code = Substitution(alphabet=ALPHABET.lower())
        self.assertEqual(code.solve("Itssg!"), "Hello!")
        self.assertEqual(code.encrypt("Hello, 42."), "Itssg, 42.")
        with self.assertRaises(ValueError):
            Substitution(alphabet="A" * 26).solve("B")

    def test_vigenere_symbols_and_validation(self):
        self.assertEqual(Vigenere(key="BC").encrypt("A-A"), "B-C")
        self.assertEqual(Vigenere(key="BC", advance_on_symbols=True).encrypt("A-A"), "B-B")
        for key in ["", "A2", "é", "A B"]:
            with self.assertRaises(ValueError):
                Vigenere(key=key).solve("x")

    def test_rotor_order_and_reset(self):
        for order, expected in [("123", "OIWVD, OFM!"), ("321", "JXGHF, QJD!")]:
            model = EnigmaMachine(rotors=ROTORS, order=order)
            self.assertEqual(model.encrypt("Hello, CNS!"), expected)
            self.assertEqual(model.solve(expected), "HELLO, CNS!")
            self.assertEqual(model.solve([expected, expected]), ["HELLO, CNS!"] * 2)

    def test_carry_before_letter_and_symbol_handling(self):
        # Identity wiring makes the sum of offsets visible in the output.
        model = EnigmaMachine(rotors=(ABC, ABC, ABC))
        self.assertEqual(model.encrypt("A-{}Aé"), "B-{}Cé")
        for previous in [0, 24, 25, 26, 675, 676, 17575, 17576]:
            model.position = previous
            count = previous + 1
            index = (count + count // 26 + count // 676) % 26
            self.assertEqual(model.encrypt("A"), ABC[index])
            self.assertEqual(model.solve(ABC[index]), "A")

    def test_bad_rotor(self):
        for kwargs in [dict(rotors=(ABC, ABC, "B" * 26)), dict(rotors=ROTORS, position=-1),
                       dict(rotors=ROTORS, order="132")]:
            with self.assertRaises(ValueError):
                EnigmaMachine(**kwargs).solve("abc")
