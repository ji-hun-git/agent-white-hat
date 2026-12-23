# Preparing for quantum computers

No quantum computer can break the cryptography in use today. This page is about preparing in time, not about an attack
that is happening. Two things make it worth starting now:

- **Recorded traffic keeps.** Whoever records encrypted traffic today can read it once a large enough machine exists.
  That concerns key exchange (RSA, Diffie-Hellman, elliptic curves), and data that must stay secret for years.
- **Changing takes years, and there is a date.** [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (October 2026)
  deprecates RSA, ECDSA, EdDSA and Diffie-Hellman after 2030 and disallows them after 2035.

Symmetric encryption and hashes (AES-256, SHA-256) stay usable; the protection log's hash chain is one of those.

## What agent-white-hat does

**Finds what needs changing.** `pah pqc [folder]` lists where a project uses cryptography that a quantum computer would
break, in the order it is worth changing: key exchange and encryption first, signatures second. It also lists what is
already post-quantum. It reads files and never fails a build; with `--json` the list can feed an inventory.

It reads the calls of the usual libraries in Python, JavaScript and TypeScript, Go, Rust, Java, Kotlin, C#, C and C++, Swift, Ruby, PHP,
shell and Solidity; keys and certificates by what is in them, whatever their name; the algorithm settings of Terraform, cert-manager,
key services and tokens (`RS256`, `ES256`); and the groups that web servers and SSH are allowed to use. A server that is held at TLS 1.2 is
listed too, since the post-quantum groups exist only in TLS 1.3.

```sh
pah pqc .                  # this project
pah pqc . --lang ko        # in Korean
```

**Checks this computer's SSH.** `pah checkup` reports (PAH-H014, low) when the SSH client offers no post-quantum key
exchange, or when `~/.ssh/config` switches it off. OpenSSH has used a hybrid key exchange by default
[since 9.0](https://www.openssh.org/pq.html) and warns about others since 10.1.

**Signs its own rules with two algorithms.** Shield bundles carry an Ed25519 and an SLH-DSA signature
([shields.md](shields.md#signed-bundles)), and both must be right. A signature made today is only at risk once such a
machine exists, but keys and formats live long: a key that people pinned in 2026 may still be trusted in 2035.

## What it does not do

- It does not make other programs quantum-safe. TLS, SSH, Git and package registries change when they are updated.
- `pah pqc` recognizes the common libraries and formats by name, in source files and configuration. It does not see
  cryptography inside compiled programs, services you call, or a library that is only named in another language's
  build system.
- SLH-DSA here is written for clarity and is not constant-time. Sign on a computer only you use. Checking a signature
  involves no secret.

## Sources

- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- NIST, [FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final)
- OpenSSH, [Post-Quantum Cryptography](https://www.openssh.org/pq.html)
- Cloudflare, [post-quantum roadmap](https://blog.cloudflare.com/post-quantum-roadmap/) (aims to finish by 2029)
