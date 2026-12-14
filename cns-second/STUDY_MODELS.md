# CNS second session — calculation models

This independent module uses the Python standard library (Python 3.10+).
It does not replace the existing practice material.

## Start

From the repository root in PowerShell:

    cd cns-second
    python -m unittest discover -s tests -p test_study_models.py

Create a Python file inside `cns-second` and import whichever models you need:

```python
from cns_second.study_models import RSA, ElGamal, DSA, DiffieHellman, Hash, HMAC
```

All examples use invented classroom values. This module performs ordinary
cryptographic calculations with supplied keys, not automatic attacks or
unknown-key recovery. The raw integer schemes are for arithmetic practice,
not production security. Group parameters must come from a trusted classroom
example; these helpers do not fully validate primality or group strength.

## RSA

```python
rsa = RSA(n=3233, e=17, message=65)
print(rsa.solve())  # 2790
print(RSA(n=3233, e=17, d=2753, ciphertext=2790).solve())  # 65
```

- n: modulus; e: public exponent; d: supplied private exponent.
- message and ciphertext are integers; provide exactly one.
- Convert your own text to an integer with `int.from_bytes(b"A", "big")`.
- Convert an integer to bytes with `m.to_bytes(max(1, (m.bit_length()+7)//8), "big")`.
  Preserve the intended length if leading zero bytes matter.
- Decryption requires d. For real RSA encryption use a vetted OAEP implementation;
  raw RSA here is not secure encryption.

## ElGamal

```python
print(ElGamal(p=23, g=5, y=8, k=3, message=7).solve())  # (10, 19)
print(ElGamal(p=23, g=5, x=6, ciphertext=(10, 19)).solve())  # 7
```

p is the group modulus, g is the generator, y is the public key, x is the
private exponent, and k is the ephemeral encryption exponent. The example
uses a fixed k only to illustrate arithmetic; real encryption requires fresh,
secure randomness. Decryption requires x.

## DSA

```python
print(DSA(p=23, q=11, g=4, y=18, digest=8, r=5, s=6).solve())  # True
```

p, q, g are group parameters; y is the public key; r and s are the signature.
digest is the already converted hash integer according to the exercise's
hashing convention. The result is a Boolean. This helper verifies signatures,
not signs them. For RSA-PSS, the existing package contains a separate pss module.

## Diffie–Hellman

```python
alice = DiffieHellman(p=23, g=5, private=3)
bob = DiffieHellman(p=23, g=5, private=6)
alice.peer_public = bob.public_key()
bob.peer_public = alice.public_key()
assert alice.solve() == bob.solve() == 6
```

The result is the raw shared integer, not a finished encryption key.
Real protocols authenticate the exchange and apply a key derivation function.

## Hash and HMAC

```python
digest = Hash(message="hello").solve()
print(Hash(message="hello", expected=digest).solve())  # True
tag = HMAC(key=b"my-key", message="hello").solve()
print(HMAC(key=b"my-key", message="hello", expected=tag).solve())  # True
```

The default algorithm is SHA-256. Text inputs use UTF-8; pass bytes for binary
inputs and bytes.fromhex(...) for hexadecimal data. Expected digests/tags
are hexadecimal strings. HMAC requires the supplied shared secret key.

## Second-session revision topics

The source course directory groups exercises into RSA, ElGamal, digital
signatures and key distribution. Study the difference between raw RSA and
padded RSA, the importance of independent strong RSA keys, fresh ElGamal and
signature randomness, and authentication of key distribution. An observed
public key or ciphertext alone is not normally sufficient to decrypt a message.
This module is a companion for checking legitimate calculations, not a
challenge-answer engine.
