# CNS implementations

Offline exercises, Python examples and tests for Computer- en netwerkbeveiliging at UAntwerpen.

## Exercise sets

| Directory | Topics | Start here |
| --- | --- | --- |
| [cns-first](cns-first/) | Classical ciphers, XOR, stream ciphers, block ciphers and hashes | [Usage guide](cns-first/README.md) · [Examples](cns-first/start.py) |
| [cns-second](cns-second/) | RSA, ElGamal, modular powers, DSA, RSA-PSS, Diffie–Hellman and KDCs | [Browser worksheet](cns-second/Practice.html) · [Usage guide](cns-second/README.md) · [Examples](cns-second/start.py) |

## Use the second set in a browser

Open [Practice.html](cns-second/Practice.html) on GitHub, click **Download raw file** and open the downloaded file locally. If you already cloned the repository, double-click `cns-second/Practice.html`. The ten exercises and 17 review questions work offline with JavaScript enabled. No Python installation is needed for the browser version.

## Reusable second-set calculation models

For Python exercises that need reusable classes, import the offline models from
`cns-second/cns_second/study_models.py`. They cover RSA and ElGamal calculations
with supplied keys, DSA signature verification, Diffie–Hellman, hashes and
HMAC. These models do not recover private keys or infer attacks from public
keys and ciphertexts.

```python
from cns_second.study_models import RSA, ElGamal, DSA, DiffieHellman, Hash, HMAC

# Decryption requires the private exponent d to be supplied.
message = RSA(n=3233, e=17, d=2753, ciphertext=2790).solve()
digest = Hash(message="hello").solve()
```

See the [model guide](cns-second/STUDY_MODELS.md) for all input fields and
examples. Run their tests from the repository root with:

```sh
cd cns-second
python -m unittest discover -s tests -p test_study_models.py -v
```

## Run the Python examples and tests

Use Python 3.10 or later. From the repository root, install the shared dependency once for the block cipher and RSA-PSS examples.

```sh
python -m pip install -r requirements.txt
```

For the first set, run the following from the repository root.

```sh
cd cns-first
python start.py
python -m unittest discover -s tests -v
```

For the second set, start from the repository root again.

```sh
cd cns-second
python start.py
python start.py --help
python -m unittest discover -s tests -v
```

The examples run locally with practice data and supplied keys. See the [second set guide](cns-second/README.md) for the optional JavaScript checks.
