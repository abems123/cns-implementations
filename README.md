# CNS implementations

Python implementations, examples and tests for Computer- en netwerkbeveiliging at UAntwerpen. Each exercise set has its own directory, setup instructions and tests.

## Exercise sets

| Directory | Topics | Start here |
| --- | --- | --- |
| [cns-first](cns-first/) | Classical ciphers, XOR, stream ciphers, block ciphers and hashes | [Usage guide](cns-first/README.md) · [Examples](cns-first/start.py) |

## Run the first set

From the repository root with Python 3.10 or later, run the following commands.

```sh
cd cns-first
python -m pip install -r requirements.txt
python start.py
python -m unittest discover -s tests -v
```

The examples run locally with practice data. The cipher classes use supplied keys and settings. The hash classes calculate and verify digests.
