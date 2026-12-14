"""Run with python start.py. Change one example at a time to use your own inputs."""

from cns_first import AES, SHA256, XOR, Vigenere, bits_to_bytes


def main():
    # 1. Start with the ciphertext. Add the provided key when you have it.
    french = Vigenere(ciphertext="Sixzb, Lrfkrct!")
    print("Missing fields:", french.missing())
    french.key = "LEMON"
    print("Vigenere:", french.solve())

    # 2. Supply one message or several. Each message starts at key position 0.
    print("Two messages:", french.solve(["ZRQ", "EAA"]))

    # 3. Use strings for binary digits. Decode the answer if it represents UTF-8.
    binary = XOR(key="101", ciphertext="11110101 10010101 00111110")
    print("XOR:", bits_to_bytes(binary.solve()).decode())

    # 4. A hash takes the original message and produces hex.
    digest = SHA256(message="abc")
    expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    print("SHA-256 matches:", digest.verify(expected))

    # 5. This example uses the optional block cipher dependency and synthetic data.
    aes = AES(key=bytes(range(16)), nonce=bytes(range(8)))
    aes.ciphertext = bytes.fromhex("587cabedef753623b6e781fe6349d9366e64b3")
    try:
        answer = aes.solve()
    except ImportError as exc:
        print("AES skipped.", exc)
    else:
        print("AES-CTR:", answer.decode())


if __name__ == "__main__":
    main()
