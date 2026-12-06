# Introduction to Cryptography

Alice sends Bob the message “release version 2.” Eve can read everything on the network. She might
also replace the version number or deliver yesterday’s release instruction a second time. Keeping
the version secret, detecting a change, and recognizing an old instruction are three different jobs.

This section adapts Todd Leonhardt’s _Practical Cryptography Engineering_. It follows the
presentation from the security of the surrounding system to the choice of a library, with examples
you can try in C and Python.
[Original presentation (PDF)](https://github.com/tleonhardt/practical_cryptography_engineering/blob/original-examples/Practical_Cryptography_Engineering.pdf)

| Chapter                                        | Question                                                                                    |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------- |
| [Protecting a message](messages.md)            | What can Bob conclude when he decrypts a message or verifies a tag?                         |
| [Ciphers and modes](ciphers.md)                | How does a cipher encrypt a whole file, and why does it need an IV or nonce?                |
| [Public keys and key exchange](public-keys.md) | How can Alice and Bob start communicating when they have never shared a secret?             |
| [Engineering choices](engineering.md)          | What did the Nintendo Switch sleep/resume design teach, and which library fits a given job? |

## Where the protection begins and ends

A lock protects a room only if the door, frame, and key custody hold up too. Trace the same boundary
for an encrypted file. Who can read the original? Where does the key live? Who can read the
decrypted copy? If the key and ciphertext are both available to the same unintended reader,
increasing the key length buys Alice nothing. An input-validation bug or a plaintext backup can
defeat the system while the encryption algorithm works exactly as specified.

An adversary can choose which part of a system to challenge. To review your own design, pick an
unwanted outcome and follow the data through every component that could cause it. For Bob’s release
instruction, the review must include the code that decides whether to act on a verified message. An
ordinary success test can pass even when that decision is wrong.

Kerckhoffs’s principle gives the review a useful starting assumption. Give Eve the algorithm, the
file format, and the program’s source code. The protection should still hold as long as the
necessary keys stay secret. Publicly analyzed algorithms and maintained implementations let
engineers examine those assumptions together.
