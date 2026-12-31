# Changelog

The shape follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the versions follow
[SemVer](https://semver.org). The version of the file format is
[a number of its own](https://github.com/Voynan/aegis/blob/main/docs/product.md#6-compatibility-promise).

## 1.0.0 — 2026-12-31

The first release with code. `0.0.0` only reserved the name.

### What it does

- **Seals and opens files of up to 256 TiB with bounded memory.** `Vault` reads and writes binary streams,
  and can open a file straight to a path. It encrypts with AES-256-GCM, with a new data key for every file. Small
  values can go in and out as `bytes`.
- **Opens a range** of a sealed file without reading all of it, when the source can seek.
- **Binds each file to a context**, such as `{"file_id": 7, "revision": 1}`. The file opens only under the same context.
- **Takes the master key from where you keep it:** bytes, an environment variable, a file, or your own key service
  through `KeySource`. With `CallerHeld`, the caller keeps the key of each file.
- **Rotates the master key** without encrypting the content again, in place or as a copy.
- **Reads the header without a key** with `aegis.inspect`.
- **Command line**, with `pip install "aegis-voynan[cli]"`: `keygen`, `seal`, `unseal`, `inspect` and `rotate`.

### File format

- This release writes and reads [format version 2](https://github.com/Voynan/aegis/blob/main/docs/file-format.md), which is frozen: every later release
  opens these files. No release ever wrote version 1.

### Requirements

- Python 3.12 to 3.15 and `cryptography` 50.0 or later. The command also needs `click` 8.1 or later.
- Intel Macs and 32-bit Windows need a [source build](https://github.com/Voynan/aegis/blob/main/docs/stack.md#32-cryptography) of `cryptography`.

### Know before you use it

- **There was no independent audit.** The maintainer and three AI models reviewed the release. The
  [audit status](https://github.com/Voynan/aegis/blob/main/docs/security.md#10-audit-status) says exactly what was done.
- Aegis does not protect against a server that is compromised while it runs, and it cannot detect that a file was
  replaced by an older one with the same context. Read the [limits](https://github.com/Voynan/aegis/blob/main/docs/security.md#3-what-aegis-does-not-defend-against).
- Nobody can recover a file whose key is lost.
