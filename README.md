# ssh-mldsa-vanity

[日本語](README.ja.md)

Generates an OpenSSH `ssh-mldsa44-ed25519` (post-quantum hybrid: ML-DSA-44 + Ed25519) key pair whose public key contains a string of your choice.

```
ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRz...Xq9katabame0Lp...
                                         ^^^^^^^^
```

The match is done against the base64 part of the public key, i.e. what appears in `authorized_keys` or `https://github.com/<user>.keys`.

## Requirements

- Linux on x86_64 with AVX2
- GCC (or Clang), make, git
- OpenSSL 3.5 or later (headers included; e.g. `openssl-devel` / `libssl-dev`)
- OpenSSH 10.x with `ssh-mldsa44-ed25519` support, to use the resulting key (check with `ssh -Q key`)

## Build

```bash
git clone https://github.com/katabame/ssh-mldsa-vanity.git
cd ssh-mldsa-vanity
make
```

`make` fetches [mldsa-native](https://github.com/pq-code-package/mldsa-native) into `third_party/` and builds it with its AVX2 backend.
Assembler warnings about `.note.GNU-stack` are harmless.

## Usage

```bash
./vanity -s <string> [-c] [-t threads] [-o output] [-C comment]
```

| Option | Description |
|---|---|
| `-s <string>` | String the public key must contain (**required**). Allowed characters: `A-Z a-z 0-9 + /` |
| `-c` | Case-sensitive match (default: case-insensitive) |
| `-t <n>` | Number of threads (default: all CPUs) |
| `-o <path>` | Private key path (default: `id_mldsa44_ed25519`); the public key is written to `<path>.pub`. Existing files are never overwritten |
| `-C <comment>` | Key comment (default: none) |

Example:

```bash
./vanity -s alice -C "alice@laptop"
```

When a match is found, the private key is saved unencrypted with mode `0600`. Set a passphrase right away:

```bash
ssh-keygen -p -f id_mldsa44_ed25519
```

Messages are shown in Japanese if your locale (`LC_ALL`, then `LC_MESSAGES`, then `LANG`) starts with `ja`, and in English otherwise. To force English, run `LC_ALL=C ./vanity ...`.

## How long does it take?

Expected time on an AMD Ryzen AI MAX+ 395 (16 cores / 32 threads, about 1.59 million keys/s). Each additional character makes the search 32x (case-insensitive) or 64x (case-sensitive) longer. Actual time varies a lot with luck.

| Length | Case-insensitive | Case-sensitive (`-c`) |
|---|---|---|
| 5 | instant | < 1 s |
| 6 | < 1 s | ~ 24 s |
| 7 | ~ 12 s | ~ 25 min |
| 8 | ~ 6 min | ~ 27 h |
| 9 | ~ 3.4 h | ~ 72 days |
| 10 | ~ 5 days | ~ 13 years |

## How it works

- Key format (as written by OpenSSH 10.x):
  - Public key blob: `string "ssh-mldsa44-ed25519"`, `string (ML-DSA-44 public key 1312 B || Ed25519 public key 32 B)`
  - Private key: `string (ML-DSA-44 seed 32 B || Ed25519 seed 32 B)`
- The Ed25519 half is generated once and kept fixed. For each attempt, a fresh random ML-DSA-44 seed is drawn from OpenSSL's CSPRNG (`RAND_priv_bytes`), since the ML-DSA part makes up over 97% of the encoded public key.
- Since OpenSSH stores only the seed, every attempt has to run the full FIPS 204 key generation. mldsa-native's AVX2 implementation is about 5.6x faster than OpenSSL's.
- Safety checks:
  - At startup, mldsa-native is compared against OpenSSL on random seeds.
  - When a key is found, its public key is recomputed with OpenSSL. If it differs, nothing is saved.

## License

MIT License. See [LICENSE](LICENSE).
mldsa-native is licensed under Apache-2.0 OR ISC OR MIT.
