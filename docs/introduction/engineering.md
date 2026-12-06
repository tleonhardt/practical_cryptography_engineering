# Engineering choices

## Case study: resuming a Nintendo Switch

The original presentation looks at the Nintendo Switch’s 1.0.0 firmware. On the Tegra X1, code
running in the Arm TrustZone secure world relied on protected memory while the system was awake.
During deep sleep, main DRAM retained power while that protected memory lost its contents. The
console therefore saved encrypted state to DRAM and restored it on wake. A power transition had
become a security boundary.

```mermaid
flowchart TD
    R["Running in protected memory"] --> S["Save state before sleep"]
    S --> M["Encrypted state in retained DRAM"]
    M --> W["Warmboot firmware restores state"]
    W --> T["Privileged execution resumes"]
```

The restore path depended on both the saved software state and the security engine configuration
used to check it. The talk describes fixed CBC IVs, reuse of key material for encryption and
authentication, and a check on a known value that covered only part of the saved engine state. A
successful check on one part could therefore say too little about the state that later governed
verification.

When reviewing a resume path, follow the dependency in reverse. Before privileged code resumes, what
vouches for the restored bytes? What vouches for the keys and parameters used to verify them? The
verification needs a root of trust that survives sleep independently of the saved data. A failed
check must stop the transition before restored state influences execution. These questions also
apply to encrypted backups and application checkpoints.

## Choosing a library

Use a maintained library with an API for the complete operation. In this repository the Python
examples use PyCA `cryptography` and the C examples use OpenSSL EVP. You can encrypt in one language
and decrypt in the other because both agree on the algorithm, key, nonce, associated data, and byte
layout. Sharing an algorithm name alone would leave much of that contract unspecified.

The presentation surveyed these libraries across desktop, mobile, and embedded platforms. Its
platform matrix describes the workshop era. For a deployment, check the library version, API,
algorithm support, and update path for the specific target.

| Library or API in the presentation                                       | Where it fits in the discussion                                             |
| ------------------------------------------------------------------------ | --------------------------------------------------------------------------- |
| OpenSSL and PyCA `cryptography`                                          | Native and Python APIs used by the current walkthroughs                     |
| libsodium and its Python binding PyNaCl                                  | The original workshop’s SecretBox and signing examples                      |
| Mbed TLS                                                                 | Portable C library used by the original embedded-oriented examples          |
| Apple CommonCrypto and Microsoft Cryptography API: Next Generation (CNG) | Platform-provided cryptographic APIs                                        |
| LibreSSL and BoringSSL                                                   | OpenSSL-derived projects with distinct consumers and compatibility policies |

The [original examples](../history.md) map the earlier libraries and file formats to the current
exercises.

## From a security goal to a walkthrough

| Goal                                 | Algorithms discussed in the presentation                                               | Try it in this repository                                                                                                    |
| ------------------------------------ | -------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Keep data private and detect changes | XSalsa20-Poly1305 (SecretBox), AES-GCM, AES-CCM, ChaCha20-Poly1305, XChaCha20-Poly1305 | [Encrypt a file](../encryption.md) with AES-256-GCM or ChaCha20-Poly1305. Change the associated data and observe the result. |
| Establish a shared secret            | Elliptic-curve Diffie–Hellman                                                          | [Establish a key](../key-establishment.md) with X25519 and HKDF or run the ML-KEM-768 encapsulation example.                 |
| Verify a publisher’s message         | ECDSA, Ed25519, RSA-PSS                                                                | [Sign and verify](../signatures.md) with Ed25519 or ML-DSA-65. Verify against a trusted public key.                          |

If the starting secret is a human password, the input has different properties from a randomly
generated key. The [password derivation walkthrough](../passwords.md) uses Argon2id with a salt and
an explicit memory cost.

## Further reading from the presentation

- Niels Ferguson, Bruce Schneier, and Tadayoshi Kohno examine how protocols and the systems around
  them fit together in
  [_Cryptography Engineering_](https://www.schneier.com/books/cryptography-engineering/).
- For the algorithms, the talk cites the first edition of Christoph Paar and Jan Pelzl’s
  [_Understanding Cryptography_](https://link.springer.com/book/10.1007/978-3-642-04101-3). The
  authors also provide a
  [video lecture series](https://www.cryptography-textbook.com/online-course/).
- For structured coursework, the talk points to Dan Boneh’s Stanford course
  [_Cryptography I_](https://www.coursera.org/learn/crypto) and David Evans’s University of
  Virginia/Udacity course _Applied Cryptography_.
