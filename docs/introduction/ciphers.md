# Ciphers and modes

## Stream ciphers

A stream cipher generates a sequence of bits called a _keystream_. Combining it with the plaintext
using exclusive OR (XOR, written ⊕) encrypts one bit at a time. XOR with the same keystream a second
time restores the original bits. For example, the plaintext bits `1100` and keystream bits `1010`
give ciphertext `0110`. Decrypting gives `0110 ⊕ 1010 = 1100`.

```mermaid
flowchart LR
    K["Key and nonce"] --> G["Keystream generator"]
    G --> X["XOR"]
    P["Plaintext"] --> X
    X --> C["Ciphertext"]
```

Salsa20, ChaCha20, and XChaCha20 are synchronous stream ciphers. The key, nonce, and stream position
determine the keystream independently of the message. A self-synchronizing cipher also uses recent
ciphertext to determine its state. With a synchronous cipher, repeating a keystream exposes a
relationship between two plaintexts because XORing their ciphertexts cancels out the shared
keystream. ChaCha20-Poly1305 pairs encryption with a tag.

## Block ciphers

A block cipher reversibly maps one fixed-size block to another under a key. AES always processes
128-bit (16-byte) blocks. The “256” in AES-256 describes the key size. AES also supports 128- and
192-bit keys.

```mermaid
flowchart LR
    P["16 plaintext bytes"] --> E["AES encrypt"]
    K["AES key"] --> E
    E --> C["16 ciphertext bytes"]
```

The talk also names Serpent and Twofish, two other AES finalists with 128-bit blocks. Rijndael, the
family from which AES was selected, has variants with larger blocks. Triple DES (3DES) is a legacy
cipher with a 64-bit block. Understanding its name is useful when reading older formats. Use the
[authenticated encryption walkthrough](../encryption.md) for new examples.

## How a mode handles a whole message

A _mode of operation_ specifies how to apply a block cipher to more than one block. Consider a
message whose first two 16-byte blocks are identical. Let `P1` and `P2` denote those blocks and `C1`
and `C2` the outputs.

### Electronic codebook (ECB)

ECB encrypts each block independently under one key. Equal inputs always give equal outputs, so an
observer can spot the repetition. This makes ECB unsuitable for protecting ordinary messages or
files.

```mermaid
flowchart LR
    P1["P1"] --> E1["Encrypt with K"] --> C1["C1"]
    P2["P2 = P1"] --> E2["Encrypt with K"] --> C2["C2 = C1"]
```

### Cipher block chaining (CBC)

CBC combines each plaintext block with the previous ciphertext block before encryption. An
initialization vector (IV) supplies the starting value for the first block. To recover a block, Bob
decrypts it and XORs the result with the previous ciphertext block, or the IV for block one. ECB and
CBC in their usual padded forms need reversible padding so the receiver can recover the exact
original length.

```mermaid
flowchart LR
    IV["IV"] --> X1["XOR"]
    P1["P1"] --> X1
    X1 --> E1["Encrypt with K"] --> C1["C1"]
    C1 --> X2["XOR"]
    P2["P2"] --> X2
    X2 --> E2["Encrypt with K"] --> C2["C2"]
```

A CBC IV must be unpredictable to someone choosing the plaintext. A fresh random block is a common
choice and can travel openly with the ciphertext. A fixed IV reveals equal message prefixes. A bare
counter is predictable. The slides also describe deriving an IV by encrypting a unique nonce as
specified by the mode. The protocol must protect the IV’s integrity along with the ciphertext. CBC
alone provides confidentiality.

### Counter mode (CTR)

CTR encrypts successive counter blocks to produce a keystream. Each input block can encode a message
nonce and a block counter. The recipient generates the same keystream and applies XOR. A partial
last block uses only the bytes it needs, so CTR needs no padding.

```mermaid
flowchart LR
    N["Nonce and block counter"] --> E["Encrypt with K"]
    E --> X["XOR"]
    P["Plaintext bytes"] --> X
    X --> C["Ciphertext bytes"]
```

Every counter block must be unique under its key, including across messages. The nonce can be
public. Reusing a nonce with the same starting counter, or letting a counter wrap, repeats
keystream. This is a different requirement from the unpredictability of a CBC IV.
[NIST’s guide to confidentiality modes](https://doi.org/10.6028/NIST.SP.800-38A)

### Authenticated modes

Galois/Counter Mode (GCM) combines counter-mode encryption with a keyed authentication calculation.
Counter with CBC-MAC (CCM) combines counter-mode encryption with a CBC-based authentication code.
Both protect associated data as well as the encrypted message. The repository pairs AES-GCM with
ChaCha20-Poly1305 to show the same authenticated file operation built on a block cipher and a stream
cipher.
[NIST’s approved block cipher modes](https://csrc.nist.gov/projects/block-cipher-techniques/BCM/Current-Modes)
