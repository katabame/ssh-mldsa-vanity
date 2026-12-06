# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`vanity` is a single-file C program (`vanity.c`). It brute-forces OpenSSH post-quantum hybrid key pairs until the base64 part of the public key contains a chosen string, then writes `openssh-key-v1` private and public key files itself, without calling `ssh-keygen`. Published as https://github.com/katabame/ssh-mldsa-vanity. Program messages, READMEs and the user are Japanese and English bilingual.

## Commands

```bash
make                                              # clones mldsa-native into third_party/ if missing, then builds
make clean && make                                # the Makefile is not a prerequisite of its targets: rebuild by hand after editing it
make CFLAGS="-O3 -march=native -Wall -Wextra -Werror"   # what CI uses; vanity.c must compile warning-free
```

- The `.note.GNU-stack` assembler warnings from mldsa-native are expected and harmless.
- `make -B` fails, because it re-runs the `git clone` rule onto the existing `third_party/` directory.

There is no unit-test suite. A change is tested by generating keys with a short search string and checking them with `ssh-keygen`:

```bash
./vanity -k mldsa44-ed25519 -s abc -t 4 -o /tmp/k   # -o must not exist; vanity never overwrites
ssh-keygen -y -f /tmp/k                              # must equal /tmp/k.pub (fields 1-2)
ssh-keygen -Y sign -f /tmp/k -n file msg             # then -Y verify against an allowed_signers line
```

- The host's OpenSSH 10.6 supports `ssh-mldsa44-ed25519`, but not `ssh-mldsa87-p384`.
- To check `mldsa87-p384` keys, build openssh-portable master in a Fedora container with podman. The host has no autoconf.
  - Packages: `dnf install autoconf automake gcc make openssl-devel zlib-ng-compat-devel`
  - Build: `autoreconf -i && ./configure && make ssh ssh-keygen`
  - Then run that `ssh-keygen` inside the container.
- `.github/workflows/build.yml` runs exactly these steps. Treat it as the reference test procedure.

## Architecture

**Search loop.** The classical half of the key (Ed25519 or P-384) is generated once at startup and kept fixed. Each worker thread repeats these steps:
1. Draw a fresh 32-byte ML-DSA seed with `RAND_priv_bytes`.
2. Run full FIPS 204 KeyGen with mldsa-native.
3. Build the SSH public key blob and base64-encode it.
4. Optionally lowercase the result, then `memmem` for the search string.

OpenSSH private keys store only the seed, so there is no shortcut around full key generation. Key generation is essentially all of the runtime.

**Key types.** Everything type-specific is in the `KEYTYPES[]` table plus the `classic` enum, and the code reads it through `g_kt`. The classical half is stored pre-encoded in `g_classic_pub` / `g_classic_prv`, so `build_blob()` and `write_keys()` stay generic. Wire formats:
- `ssh-mldsa44-ed25519`
  - Public: `string(name) || string(mldsa44_pk[1312] || ed25519_pk[32])`
  - Private: `string(seed[32] || ed25519_seed[32])`
- `ssh-mldsa87-p384`
  - Public: `string(name) || string(mldsa87_pk[2592] || string(P-384 uncompressed point[97]))`
  - Private: `string(seed[32] || mpint(scalar))`
  - The mpint is 48 or 49 bytes, with a leading `00` when the top bit is set. Both cases must keep working.
  - This format comes from openssh-portable `ssh-mldsa-ecdsa.c` (commit `0b7ebf7`, development only, not yet released). The CI "development" job builds OpenSSH master and catches upstream format changes.

**Adding a key type** touches all of these:
- a `KEYTYPES[]` entry
- a classical-key generator
- a per-level object in the `Makefile`
- the README tables in both languages
- the CI loop

**mldsa-native linkage.** `third_party/` is gitignored and cloned unpinned at HEAD; the user chose not to pin it. The Makefile does a multilevel build:
- It compiles `mldsa_native.c` twice: level 44 with `MLD_CONFIG_MULTILEVEL_WITH_SHARED`, and level 87 with `MLD_CONFIG_MULTILEVEL_NO_SHARED`.
- It assembles `mldsa_native_asm.S` once, with the shared flags.
- The symbols come out as `mldsa44_keypair_internal` and `mldsa87_keypair_internal`.
- `vanity.c` includes the header with `MLD_CONFIG_CONSTANTS_ONLY` and declares those two prototypes by hand.

**Correctness guards.** OpenSSL is used only to cross-check mldsa-native, which must produce identical public keys from the same seed:
- `selftest()` at startup, on 16 random seeds.
- `crosscheck_openssl()` on the found key before anything is written. If they disagree, nothing is saved.

Keep both checks when changing the key generation path.

**i18n.** Every user-visible string goes through `T(en, ja)`. `detect_lang()` picks Japanese when the first non-empty variable of `LC_ALL`, `LC_MESSAGES`, `LANG` starts with `ja`. Both variants of a format string must take the same arguments.

## Repository conventions

- **Git object format.** The GitHub repo uses SHA-256 object IDs. `actions/checkout` cannot fetch from it, so CI uses a custom `git clone` step. Keep that step. The local clone must also be SHA-256.
- **CI container.** CI runs in `fedora:latest` containers, because OpenSSL 3.5 or later is needed for ML-DSA. The image lacks `which` (use `command -v`) and `diff` (CI installs `diffutils`).
- **Bilingual docs.** `README.md` (English) and `README.ja.md` (Japanese) have the same content. Update both. Their timing tables are computed from measured keys/s on a Ryzen AI MAX+ 395:
  - mldsa44-ed25519: about 1.6 M keys/s
  - mldsa87-p384: about 0.62 M keys/s
  - The expected number of attempts is `32^n` (case-insensitive) or `64^n` (case-sensitive), divided by the number of base64 positions where a match could start.
- **Key files.** `id_*` files in the working tree may be the user's real keys. They are gitignored. Never commit, print or delete them.
