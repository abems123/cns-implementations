# CNS · First challenges

Create a Python object with the data you have. Call `.missing()` to see which fields you still need, fill them in, then call `.solve()`.

```python
from cns_first import Vigenere

model = Vigenere(ciphertext="Sixzb, Lrfkrct!")
print(model.missing())        # ('key',)
model.key = "LEMON"
print(model.solve())          # Hello, Antwerp!
print(model.solve(["ZRQ", "EAA"]))  # ['ONE', 'TWO']
```

Ciphers decrypt with the settings you supply. Hashes compute a digest or check a message. The package runs locally and includes no attack selection, key recovery, hash reversal, or flag submission. The examples use practice messages.

## Run it in PowerShell or PyCharm

1. Extract the ZIP. Open the folder containing `start.py` in PyCharm or a terminal. Use Python 3.10 or newer.
2. Run the following commands with the same Python interpreter. Only AES, DoubleAES and DES need the dependency.
3. Edit `start.py`, or copy a Python example below into a new file beside it. To use the classes in an existing project, copy the `cns_first` folder next to your script.

```powershell
python -m pip install -r requirements.txt
python start.py
```

If Windows uses `py` as your launcher, replace `python` with `py` in both commands. The demo prints `Hello, Antwerp!`, `['ONE', 'TWO']`, `CNS`, a successful SHA-256 check and `Hello from Antwerp!`.

## Pick a class

| Exercise or topic | Class | Supply in addition to the ciphertext | Result |
|---|---|---|---|
| Switcheroo · supplied mapping | `Substitution` | `alphabet` in plaintext A–Z order | Text |
| The French Cipher · Vigenère | `Vigenere` | `key` as letters | Text |
| Dutch Exclusivity | `XOR` | `key` as bits or bytes | Same format as input |
| My First Enigma Machine | `EnigmaMachine` | `rotors=(r1, r2, r3)` | Uppercase text |
| Replanting | `Replanting` | `seed` as an integer | Bytes |
| Secure Bank · stream cipher | `Salsa20` | `key`, `nonce` and optional `position` | Bytes |
| Key standardisation | `DES` | 8-byte `key` | Bytes |
| Noncense | `AES` | `key` and 8-byte `nonce` | Bytes |
| AES 2 demo version | `DoubleAES` | Two full keys, `key1` and `key2` | Bytes |
| Better Hash | `BetterHash` | Supply `message` instead of ciphertext | Hex digest |
| Secure Bank 2 · digest calculation | `SHA256` | Supply `message` instead of ciphertext | Hex digest |

The last two rows cover the digest calculations only. The table covers the repository's four first-set folders plus the two basic ciphers from the course page. It excludes later sets, account operations and exercises that require discovering unknown values.

## Give the object your data

- **Store it** with `model.ciphertext = value` and call `model.solve()`. Passing it in the constructor works too.
- **Use it once** with `model.solve(value)`. The stored input stays unchanged.
- **Give several messages** with `model.solve([a, b])`. Each starts at the same configured position. Each result keeps its input's place. If the messages have different nonces or IVs, give each message its own object.
- **Check the setup** with `model.missing()`. An empty tuple means every required field is present. The operation checks types, lengths and modes. A call with missing fields raises `MissingData`, whose `.fields` contains their names.
- **Try a round trip** with `model.solve(model.encrypt(message))` on one practice message. Use new nonces for new stream or CTR encryptions under the same key. All fixed parameters below are classroom examples.

### Text, hex and binary files

| What you have | What to pass to Python |
|---|---|
| Ordinary text for a text cipher | `"Hello"` |
| Ordinary text for a byte cipher | `"Hello".encode("utf-8")` |
| Hex characters such as `43 4e 53` | `bytes.fromhex("43 4e 53")` |
| A text file containing hex | `bytes.fromhex(Path("sample.hex").read_text(encoding="ascii"))` |
| A binary file | `Path("sample.bin").read_bytes()` |
| A bit string for XOR | `"01000011 01001110 01010011"` |

For the file examples, import `Path` with `from pathlib import Path`. Keep binary output as bytes. Use `answer.hex()` to inspect it, `answer.decode("utf-8")` for UTF-8 text or `Path("answer.bin").write_bytes(answer)` to save it. A hex string contains two characters per byte. For example, `b"41"` contains two bytes, while `bytes.fromhex("41")` contains one.

## Basic cryptography

### Substitution and Vigenère

For substitution, the first letter of `alphabet` is the encrypted form of A, the second is the encrypted form of B, and so on. Vigenère repeats the provided keyword. Both preserve case and punctuation. Vigenère skips punctuation when advancing the key unless you set `advance_on_symbols=True`.

```python
from cns_first import Substitution, Vigenere

mapping = Substitution(alphabet="QWERTYUIOPASDFGHJKLZXCVBNM")
assert mapping.solve("Itssg!") == "Hello!"

french = Vigenere(key="LEMON")
assert french.solve("Xiqh ne raca.") == "Meet at noon."
```

### XOR

Match the types of `key` and `ciphertext`. Strings contain binary digits and optional whitespace. Bytes are processed one byte at a time. The key repeats as needed.

```python
from cns_first import XOR, bits_to_bytes

model = XOR(key="101", ciphertext="11110101 10010101 00111110")
bits = model.solve()
assert bits == "010000110100111001010011"
assert bits_to_bytes(bits).decode() == "CNS"
assert XOR(key=b"\xff").solve(b"\x00\x01") == b"\xff\xfe"
```

### EnigmaMachine

Always give the rotors as `(R1, R2, R3)`. The default `order="123"` follows the written exercise. Use `order="321"` to match the nested calls in `basic_cryptography/enigma_machine.py`. The class automatically reverses the selected path when decrypting.

Each A–Z letter steps the first rotor **before** conversion. Punctuation passes through without stepping. Set `position` to the number of letters already processed. The example uses three sample alphabets.

```python
from string import ascii_uppercase as abc
from cns_first import EnigmaMachine

rotors = ("QWERTYUIOPASDFGHJKLZXCVBNM", abc[::-1], abc[3:] + abc[:3])
machine = EnigmaMachine(rotors=rotors, order="123")
assert machine.solve("OIWVD, OFM!") == "HELLO, CNS!"
machine.order = "321"
assert machine.solve("JXGHF, QJD!") == "HELLO, CNS!"
```

## Stream ciphers

`Replanting` takes a supplied seed from 0 through 2³¹ − 1. `Salsa20` takes a 16- or 32-byte key and an 8-byte nonce. Its `position` counts **64-byte blocks** from zero. The example uses the inputs from symmetric encryption slide 54 with a new practice message. Enter decimal `17` directly. The class handles the little-endian word layout.

```python
from cns_first import Replanting, Salsa20

assert Replanting(seed=42).solve(bytes.fromhex("cac7f6")) == b"CNS"

stream = Salsa20(
    key=bytes.fromhex("4ff69c8e1e610aa5c72875cd8c7c69c8"),
    nonce=bytes.fromhex("341f8a2905ca7af8"),
    position=17,
)
assert stream.initial_state()[8:10] == (17, 0)
stream.ciphertext = bytes.fromhex("631db70e8e606d470a05273cf94e43c1db2e1e")
assert stream.solve() == b"Hello from Antwerp!"
```

## Block ciphers

### AES in CTR mode

`AES` defaults to the Noncense format. The first 8 bytes of the input block are the nonce. The final 8 bytes are a big-endian counter starting at **1**. Set `initial_value=0` if the data was produced with a zero start. CTR accepts partial blocks.

```python
from cns_first import AES

model = AES(ciphertext=bytes.fromhex("587cabedef753623b6e781fe6349d9366e64b3"))
assert model.missing() == ("key", "nonce")
model.key = bytes(range(16))
model.nonce = bytes(range(8))
assert model.solve().decode() == "Hello from Antwerp!"
```

### DES and double AES

`DES` defaults to ECB. For CBC use `DES(mode="CBC", key=key, iv=iv)` with an 8-byte IV. For single AES in ECB mode use `AES(mode="ECB", key=key)`. AES keys are 16, 24 or 32 bytes long.

Give `DoubleAES` both keys in encryption order. It decrypts in reverse order. Raw ECB and CBC need complete blocks of 8 bytes for DES or 16 bytes for AES. Set `pkcs7=True` only when the plaintext was padded with PKCS#7. DoubleAES applies or removes padding once.

```python
from cns_first import DES, DoubleAES

des = DES(key=bytes.fromhex("133457799bbcdff1"))
assert des.solve(bytes.fromhex("85e813540f0ab405")).hex() == "0123456789abcdef"

double = DoubleAES(key1=bytes(range(16)), key2=bytes(range(16, 32)))
double.ciphertext = bytes.fromhex("d023a62bdf5c1676ac4325600b2c4e86")
assert double.solve().hex() == "00112233445566778899aabbccddeeff"
```

## Hashing

Give `message` as text or bytes. Text uses UTF-8. `.solve()` returns lowercase hex and `.verify(expected_hex)` returns a Boolean. Use `canonical_json` when the exercise specifies sorted keys, compact separators and ASCII escaping.

```python
from cns_first import BetterHash, SHA256, canonical_json

assert BetterHash(message="CNS").solve() == "405673"
digest = SHA256(message="abc")
assert digest.verify("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
assert canonical_json({"b": 2, "a": 1}) == b'{"a":1,"b":2}'
assert SHA256(message=canonical_json({"b": 2, "a": 1})).solve() == SHA256().solve('{"a":1,"b":2}')
```

## Checks and troubleshooting

| What happened | What to check |
|---|---|
| `ModuleNotFoundError` for `cns_first` | Keep the entire package folder next to your script. Avoid naming your own script `cns_first.py`. |
| A message says `needs key, nonce` | Assign the named inputs, then call `.solve()` again. |
| `ciphertext[1]` appears in an error | Check the second item in the batch. Indexing starts at 0. |
| The byte count is twice what you expected | Convert hexadecimal text with `bytes.fromhex`. |
| Decrypted bytes fail to decode | Inspect `.hex()` and check the input format, key, mode, counter, and padding. Binary files may contain arbitrary bytes. |
| A hash differs | Check spaces, text encoding, JSON formatting and the final newline. |

Run the tests from the same directory as `start.py`. Install the dependency first for the complete suite.

```powershell
python -m unittest discover -s tests -v
```

These are offline teaching models. A successful decryption does not prove message authenticity. Use the included data for practice and avoid using these examples to protect real information.
