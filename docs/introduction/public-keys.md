# Public keys and key exchange

## The key distribution problem

Alice and Bob could meet in person to exchange a shared secret. Sending it openly on the channel Eve
monitors would give Eve the same access. With 20 people, each person would need a separate secret
for 19 peers. Counting each pair once gives 20 × 19 / 2 = **190 pairwise secrets**. For a group of
size _n_, the count is _n_ × (_n_ − 1) / 2.

Public-key cryptography lets each person distribute a public key for a given purpose and keep its
private counterpart secret. The group can distribute 20 public keys for that purpose. Everyone still
needs an authentic way to identify a peer’s key, such as validating a certificate or comparing a
fingerprint over a trusted channel.

## Encrypting for Bob and verifying Alice

For public-key encryption, the recipient owns the private key. Anyone with Bob’s authentic
encryption public key can encrypt for him. For a signature, the sender owns the private signing key.
Anyone with Alice’s authentic verification key can check the signed bytes. These operations use
algorithms and key pairs intended for their respective purposes.

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    Note over A,B: Confidential message for Bob
    A->>A: Encrypt with Bob's public key
    A->>B: Ciphertext
    B->>B: Decrypt with Bob's private key
    Note over A,B: Signed message from Alice
    A->>A: Sign with Alice's private key
    A->>B: Message and signature
    B->>B: Verify with Alice's public key
```

A verifier needs only public information to check a signature. This is why Bob can forward a signed
release to another verifier without giving them the power to sign the next release. The signed bytes
remain readable. Follow the [digital signatures walkthrough](../signatures.md) to sign in C and
verify in Python, then see what happens when one byte changes.

## Agreeing on a key with Diffie–Hellman

In elliptic-curve Diffie–Hellman (ECDH), Alice and Bob agree on a curve and a public base point _P_.
Alice keeps a random scalar _a_ private and sends the public point _A = aP_. Bob does the same with
_b_ and _B = bP_. Multiplying the peer’s public point by one’s own private scalar gives the same
point on both sides because _aB = abP = bA_. A passive listener sees the public values but faces a
computationally hard problem in recovering the secret.

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    A->>B: Public value A
    B->>A: Public value B
    A->>A: Combine private a with public B
    B->>B: Combine private b with public A
    Note over A,B: Same secret and context<br/>yield matching keys
```

An active peer could substitute public values during an unauthenticated exchange. An authenticated
protocol binds the exchange to the parties and the conversation. A key derivation function (KDF)
converts the shared secret into key material for a particular purpose. The
[key establishment walkthrough](../key-establishment.md) illustrates the calculation with X25519 and
HKDF-SHA-256.

## Using public keys for bulk data

In hybrid encryption, public-key operations establish a shared secret, and symmetric authenticated
encryption protects the file or stream. This keeps expensive public-key operations independent of
the length of the file. A key encapsulation mechanism (KEM) is one way to establish that secret. The
sender uses the recipient’s public key to produce a secret and an encapsulation. The recipient
recovers the secret with the private key.

The slides anticipated a threat from large quantum computers to classical public-key algorithms such
as RSA and ECDH. The migration question now has published standards. The companion labs cover
ML-KEM-768 for establishing a secret and ML-DSA-65 for signing. Each serves a different purpose.
[ML-KEM standard](https://doi.org/10.6028/NIST.FIPS.203) ·
[ML-DSA standard](https://doi.org/10.6028/NIST.FIPS.204)
