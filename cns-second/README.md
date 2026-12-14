# CNS · Second set

**Double-click [Practice.html](Practice.html)** in your local copy to start. On GitHub, click **Download raw file** on that page and open the downloaded file in your browser. The worksheet runs locally with JavaScript enabled, without a server or Python.

1. Choose one of the ten exercises. Each starts with a working example.
2. Select **Clear fields** before entering a different problem. Otherwise the values you leave untouched stay in the calculation. The result changes as you type. If a number is missing, the page lists it.
3. Select **How it works** to show or hide the substitutions. **Load example** restores the current exercise.
4. Use **Concept review** to search 17 questions by topic, including RSA timing, OAEP, ElGamal randomness, signature nonces and authentication during key exchange. Select a question to reveal its answer. The references use printed slide numbers.

The page keeps your edits when you switch exercises. Reloading starts over. There are no network dependencies or uploads. The RSA-PSS example uses the browser's built-in Web Crypto API.

## Scope

These are classroom calculations from the topic 5–7 section of the course calendar. Numbers are nonnegative decimal integers with at most six digits. For key generation, the modulus must also fit in six digits. Use practice values only. The arithmetic assumes the supplied key and group parameters belong to the exercise. Range checks do not certify a key or group.

RSA and ElGamal each work with one integer message. RSA decryption needs the supplied private exponent d. ElGamal decryption needs Xₐ, the private exponent called x here. Slide 65 labels Xₐ as public, but slide 60 defines Xₐ as private and Yₐ as public. The example uses Xₐ = 5. The RSA-PSS exercise checks edited text against one fixed public example. No private signing key is included. The attack topics are conceptual review only. The worksheets do not discover keys or identify, run or submit attacks.

| Worksheet | Practice input | Result | Course reference |
|---|---|---|---|
| RSA decryption | n = 187, d = 23, C = 11 | M = 88 | Part 4, slide 26 |
| RSA encryption | n = 187, e = 7, M = 88 | C = 11 | Part 4, slide 24 |
| RSA key generation | p = 17, q = 11, e = 7 | n = 187, φ(n) = 160, d = 23 | Part 4, slide 22 |
| Modular powers | 7 raised to 21, modulo 127 | 108 | Part 4, slide 32 |
| ElGamal decryption | q = 19, x = 5, (11, 5) | M = 17 | Part 4, slide 65 |
| ElGamal encryption | q = 19, α = 10, x = 5, M = 17, k = 6 | (11, 5) | Part 4, slide 63 |
| DSA verification | p = 23, q = 11, g = 4, y = 18, z = 4, (r, s) = (2, 9) | Valid. Change z to 5 to see a failed check. | Part 4, slides 74–76 |
| RSA-PSS verification | Exact text `Meet at 10:00.` | Valid. Adding a space changes the result. | Part 4, slides 77–80 |
| Diffie–Hellman | q = 23, α = 5, a = 6, b = 15 | Both participants get 2 | Part 5, slides 23–24 |
| KDC key counts | 10 users | 45 pairwise keys or 10 master keys | Part 5, slide 17 |

The signature, Diffie–Hellman and KDC examples use original practice data. The course references are the 2026–27 Introduction (calendar on slide 16), Asymmetric Encryption v2 and Mutual Trust slide decks. Part 5 here covers key distribution through slide 47.

## Optional Python version

Use Python 3.10 or later. Run the following in `cns-second/`. Only the Python RSA-PSS exercise needs the dependency in the repository’s shared [requirements.txt](../requirements.txt).

```powershell
python start.py
python start.py --help
python start.py rsa n=187 d=23 c=11
python start.py elgamal q=19 x=5 c1=11 c2=5
python start.py dh 23 5 6 15
python -m pip install -r ../requirements.txt
python start.py pss "Meet at 10:00."
python -m unittest discover -s tests -v
```

With only the topic name the command runs the built-in example. When passing your own numbers, use all the named fields in any order, or the positional order shown by `--help`. A partial set never silently inherits example values.

```python
from cns_second import RSA, ElGamal, DiffieHellman, DSA, KDC

exercise = RSA(n=187, ciphertext=11)
assert exercise.missing() == ("d",)
exercise.d = 23
assert exercise.solve() == 88

eg = ElGamal(q=19, alpha=10, x=5)
assert eg.encrypt(17, k=6) == (11, 5)
assert eg.solve((11, 5)) == 17

both = DiffieHellman(q=23, alpha=5, a=6, b=15).solve()
assert both["Alice"] == both["Bob"] == 2

assert DSA(p=23, q=11, g=4, y=18, z=4, r=2, s=9).solve()
assert KDC(users=10).solve() == {"pairwise": 45, "with_kdc": 10}
```

For RSA and ElGamal, `.missing()` lists what a no-argument decryption call needs. Passing the ciphertext to `.solve(value)` uses that value once and leaves the stored input unchanged. `.encrypt()` uses its own required fields.

For optional JavaScript checks, run `node tests/worksheet.cjs` and `node tests/controls.cjs` with Node.js 24 from the same directory. The control test uses an in-memory stand-in for the document and does not check browser rendering.
