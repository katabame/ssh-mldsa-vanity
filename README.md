# ssh-mldsa-vanity

[日本語](README.ja.md)

Generates an OpenSSH post-quantum hybrid key pair whose public key contains a string of your choice.

| Key type | Algorithms | OpenSSH |
|---|---|---|
| `ssh-mldsa44-ed25519` (default) | ML-DSA-44 + Ed25519 | 10.x |
| `ssh-mldsa87-p384` | ML-DSA-87 + ECDSA P-384 | development version (not yet released) |

```
ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRz...Xq9katabame0Lp...
                                         ^^^^^^^^
```

The match is done against the base64 part of the public key, i.e. what appears in `authorized_keys` or `https://github.com/<user>.keys`.

## Requirements

- Linux on x86_64 with AVX2
- GCC (or Clang), make, git
- OpenSSL 3.5 or later (headers included; e.g. `openssl-devel` / `libssl-dev`)
- To use the resulting key, an OpenSSH that supports its key type (check with `ssh -Q key`)

## Build

```bash
git clone https://github.com/katabame/ssh-mldsa-vanity.git
cd ssh-mldsa-vanity
make
```

`make` fetches [mldsa-native](https://github.com/pq-code-package/mldsa-native) into `third_party/` and builds ML-DSA-44 and ML-DSA-87 with its AVX2 backend.
Assembler warnings about `.note.GNU-stack` are harmless.

## Usage

```bash
./vanity -s <string> [-k type] [-c] [-t threads] [-o output] [-C comment]
```

| Option | Description |
|---|---|
| `-s <string>` | String the public key must contain (**required**). Allowed characters: `A-Z a-z 0-9 + /` |
| `-k <type>` | Key type: `mldsa44-ed25519` (default) or `mldsa87-p384`. The `ssh-` prefix is optional |
| `-c` | Case-sensitive match (default: case-insensitive) |
| `-t <n>` | Number of threads (default: all CPUs) |
| `-o <path>` | Private key path (default: `id_mldsa44_ed25519` or `id_mldsa87_p384`); the public key is written to `<path>.pub`. Existing files are never overwritten |
| `-C <comment>` | Key comment (default: none) |

Examples:

```bash
./vanity -s alice -C "alice@laptop"
./vanity -k mldsa87-p384 -s alice
```

When a match is found, the private key is saved unencrypted with mode `0600`. Set a passphrase right away:

```bash
ssh-keygen -p -f id_mldsa44_ed25519
```

Messages are shown in Japanese if your locale (`LC_ALL`, then `LC_MESSAGES`, then `LANG`) starts with `ja`, and in English otherwise. To force English, run `LC_ALL=C ./vanity ...`.

> [!NOTE]
> `ssh-mldsa87-p384` is only in OpenSSH's development version so far. Its key format could still change before release. This tool follows the format in openssh-portable as of December 2026 (commit `0b7ebf7`).

## How long does it take?

Expected time on an AMD Ryzen AI MAX+ 395 (16 cores / 32 threads). Each additional character makes the search 32x (case-insensitive) or 64x (case-sensitive) longer. Actual time varies a lot with luck.

| Length | mldsa44-ed25519<br>case-insensitive | mldsa44-ed25519<br>case-sensitive (`-c`) | mldsa87-p384<br>case-insensitive | mldsa87-p384<br>case-sensitive (`-c`) |
|---|---|---|---|---|
| Speed | 1.6 M keys/s | | 0.62 M keys/s | |
| 5 | instant | < 1 s | instant | < 1 s |
| 6 | < 1 s | ~ 24 s | < 1 s | ~ 31 s |
| 7 | ~ 12 s | ~ 25 min | ~ 15 s | ~ 33 min |
| 8 | ~ 6 min | ~ 27 h | ~ 8 min | ~ 35 h |
| 9 | ~ 3.4 h | ~ 72 days | ~ 4.4 h | ~ 93 days |
| 10 | ~ 5 days | ~ 13 years | ~ 6 days | ~ 16 years |

ML-DSA-87 key generation is about 2.7x slower than ML-DSA-44, but its public key is about twice as long, so there are about twice as many places a match can appear.

## How it works

- Key formats:
  - `ssh-mldsa44-ed25519` (checked against OpenSSH 10.6 output)
    - Public key blob: `string "ssh-mldsa44-ed25519"`, `string (ML-DSA-44 public key 1312 B || Ed25519 public key 32 B)`
    - Private key: `string (ML-DSA-44 seed 32 B || Ed25519 seed 32 B)`
  - `ssh-mldsa87-p384` (checked against openssh-portable source and output)
    - Public key blob: `string "ssh-mldsa87-p384"`, `string (ML-DSA-87 public key 2592 B || string(P-384 uncompressed point 97 B))`
    - Private key: `string (ML-DSA-87 seed 32 B || mpint(P-384 private scalar))`
- The classical half (Ed25519 or P-384) is generated once and kept fixed. For each attempt, a fresh random ML-DSA seed is drawn from OpenSSL's CSPRNG (`RAND_priv_bytes`), since the ML-DSA part makes up almost all of the encoded public key.
- Since OpenSSH stores only the seed, every attempt has to run the full FIPS 204 key generation. mldsa-native's AVX2 implementation is about 5.6x faster than OpenSSL's.
- Safety checks:
  - At startup, mldsa-native is compared against OpenSSL on random seeds.
  - When a key is found, its public key is recomputed with OpenSSL. If it differs, nothing is saved.

## License

MIT License. See [LICENSE](LICENSE).
mldsa-native is licensed under Apache-2.0 OR ISC OR MIT.
