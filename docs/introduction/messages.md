# Protecting a message

## Symmetric encryption

Alice and Bob share a secret key. Alice encrypts the **plaintext** (the original message) and sends
the resulting **ciphertext**. Bob uses the same key to reverse the operation. Eve sees the
ciphertext and may learn its length or when it was sent. Recovering the contents requires the key.

```mermaid
flowchart LR
    A["Alice encrypts with the shared key"] --> C["Ciphertext on the channel"]
    C --> B["Bob decrypts with the shared key"]
    C -.-> E["Eve can copy the ciphertext"]
```

## Message authentication

A **message authentication code** (MAC) answers a different question. Alice computes a tag over the
message with a shared authentication key. Bob checks the tag with the same key. If Eve changes the
version number in the message, the original tag fails verification. With a MAC alone, Eve can still
read the version number. Either key holder can produce a valid tag, so Bob cannot use it to prove to
a third party that Alice wrote the message.

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    A->>A: Compute MAC over the message
    A->>B: Message and tag
    B->>B: Verify tag with the shared key
    Note over B: Discard on failure
```

## Encryption and authentication together

The slides show **encrypt-then-MAC**. Alice encrypts with one key, then uses an independent key to
authenticate the ciphertext and the parameters needed to interpret it. Bob verifies the tag before
decrypting. For application code, an **authenticated encryption with associated data** (AEAD) API
handles these operations together. The associated data stays visible. Both parties must supply the
same bytes for verification to succeed.

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    A->>A: Seal message with key, nonce, and label
    A->>B: Nonce, ciphertext, and tag
    B->>B: Open with shared key and expected label
    alt Valid tag
        B->>B: Release plaintext
    else Verification failed
        B->>B: Discard
    end
```

Try changing only the associated-data label in the
[authenticated encryption walkthrough](../encryption.md). The file bytes stay identical, yet opening
the file fails. The tag binds that ciphertext to that label under the shared key.

## Replay, order, and delivery

Suppose Eve records a valid release instruction and sends it to Bob twice. Both copies pass the same
cryptographic check. A protocol can authenticate a sequence number along with the instruction and
have Bob remember which numbers he has accepted for this session. Bob can then reject duplicates and
enforce the ordering his application requires. Even a correctly authenticated sequence leaves Eve
free to delay or drop messages. Timeouts, acknowledgments, and a policy for retries belong to the
surrounding protocol.
