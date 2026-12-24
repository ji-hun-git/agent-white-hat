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
pah pqc . --cbom > cbom.json
```

`--cbom` writes the same list as a cryptographic bill of materials in [CycloneDX 1.7](https://cyclonedx.org/docs/1.7/json/), the format that
inventories and auditors read: one entry per algorithm, every file and line it was seen at, and its NIST security category (0 for what a quantum
computer breaks). The same project always gives the same file, so a change in it is a change in the project.

**Says which versions are too old.** Most of the work here is an update: TLS programs agree on keys with X25519MLKEM768 by themselves once they are new enough. `pah pqc` reads Dockerfiles, compose
files, `go.mod`, `Cargo.lock`, `.nvmrc`, `.node-version` and `.tool-versions` and names what is not:

| Runs on | New enough from | Good to know |
|---|---|---|
| OpenSSL | 3.5 | Debian 13, Ubuntu 25.10, Alpine 3.22; Debian 12 and Ubuntu 24.04 carry an older one |
| Go | 1.24 | a `go.mod` that still says `go 1.23` leaves it off, with a newer Go as well; `tlsmlkem=0` switches it off |
| Node.js | 22.20, 24.5 | 20 never got it |
| rustls | 0.23.27 | older ones know it and do not prefer it |
| Caddy, Traefik | 2.10; 3.4.2 and 2.11.26 | |

Only what a file states for certain is listed. `node:22` is whatever was built last, so it is left alone; `node:22.11` is not. Of the stages of a Dockerfile the last one counts, because that is what
runs, and a Go image wherever it stands, because a Go program carries its own TLS. An image that nobody told the tool about is not mentioned, which does not make it new enough: ask the running
server instead.

**Asks a server.** `pah pqc --server example.com` says whether a server agrees on its keys in a way that a recording made today will not give away later.

```sh
pah pqc --server api.example.com --server example.com:8443 --server ssh://git.example.com
```

It opens the handshake and never finishes it. In TLS 1.3 a client may name the groups it knows without sending a key, and the server answers with the one it wants
([RFC 9846, 4.2.4 and 4.3.8](https://www.rfc-editor.org/rfc/rfc9846#section-4.3.8)); an SSH server lists its key exchanges in its first packet. So nothing is computed, nothing is logged in to, and
only the server's name leaves your computer. The answer is one of four: post-quantum, partly (it could, but prefers a classical exchange), not, or not known. A server that does not answer
properly is never called safe. Seven large sites and two SSH servers were asked with OpenSSL 3.5.7 and OpenSSH 10.5 as well on 2026-12-24, and all nine answers agreed. That day
`https://github.com` still chose X25519 while `ssh://github.com` chose ML-KEM, so for code that must stay secret for years, cloning over SSH was the better choice.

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
- IETF, [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) (the hybrid groups of TLS 1.3) and [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042) (ML-KEM in SSH)
- Release notes behind the versions, read on 2026-12-24: [OpenSSL](https://github.com/openssl/openssl/blob/master/CHANGES.md), [Go 1.24](https://go.dev/doc/go1.24) and
  [its settings](https://go.dev/doc/godebug), [Node.js, by the OpenSSL each release carries](https://nodejs.org/dist/index.json), [rustls](https://github.com/rustls/rustls/releases),
  [Caddy 2.10](https://github.com/caddyserver/caddy/releases/tag/v2.10.0), [Traefik](https://github.com/traefik/traefik/blob/master/CHANGELOG.md)
- Cloudflare, [post-quantum roadmap](https://blog.cloudflare.com/post-quantum-roadmap/) (aims to finish by 2029)
