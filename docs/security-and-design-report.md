# Security and Design Report - PWM Password Manager

## 1. Scope

PWM is a Windows-focused, single-user command-line password manager implemented in C++20. This report describes the encryption methods, memory-management practices, secure persistence, logging, access controls, testing, and known limitations implemented in the project.

The system is a secure-programming course prototype. It has not undergone an independent security audit or penetration test.

## 2. System and Threat Model

### Protected assets

- Master password
- Vault key
- Generated and stored account passwords
- Derived wrapping key
- Credential-file authentication key
- Account credential state

### Intended boundary

PWM protects a single Windows user's data from casual file inspection, accidental modification, malformed persistence data, and ordinary application misuse. Data is kept beneath the user's `%LOCALAPPDATA%\pwm` directory.

### Out of scope

PWM does not protect against:

- Malware or a debugger running with the Windows user's privileges or higher
- Operating-system, firmware, hypervisor, or hardware memory capture
- An attacker who legitimately controls the same Windows account
- Clipboard-history features or other applications already present on the desktop
- Hibernation, crash dumps, swap files, OpenSSL internals, or physical-storage recovery
- Secure erasure from SSD internals, backups, snapshots, journals, or filesystem caches
- Loss or recovery of a forgotten master password

## 3. Encryption Design

### Master password and vault key

During initialization, PWM generates:

- A cryptographically random 16-byte vault salt
- A cryptographically random 32-byte vault key

It derives a 32-byte wrapping key using:

- PBKDF2-HMAC-SHA-256
- 200,000 iterations
- The per-vault random 16-byte salt

The vault key is encrypted with AES-256-GCM using a random 12-byte nonce. AES-GCM supplies confidentiality and authentication. The resulting vault file also records a format magic and version.

The implementation is in `Vault::initialize`, `Vault::deriveKey`, `Vault::saveVaultKey`, and `Vault::loadVaultKey`.

### Stored credentials

Each stored password is protected with AES-256-GCM using:

- The unlocked 32-byte vault key
- A fresh random 12-byte nonce
- A separate AES-GCM tag stored with the ciphertext

The account name is included in the credential record but is not encrypted. Password plaintext is not written to the credential file.

### Credential-file integrity

Credential-file metadata and record data are authenticated with HMAC-SHA-256. The HMAC key is derived from the vault key by a fixed label using HMAC-SHA-256.

The format includes a magic value, version, record count, bounded fields, timestamps, nonce, ciphertext, and a 32-byte authentication tag. Parsing checks:

- Maximum file size
- Maximum record count
- Maximum account-name and password-field lengths
- Duplicate account names
- Timestamp ranges and ordering
- Exact version and supported migration formats
- Authentication before state is replaced

Failed loads leave existing in-memory credential state unchanged.

### Randomness

OpenSSL supplies cryptographically random bytes for:

- Vault salts
- Vault-key and password-generation data
- AES-GCM nonces
- Atomic temporary-file suffixes

Generated passwords contain 16 characters from an alphanumeric and punctuation character set. Rejection sampling avoids modulo bias.

## 4. Memory Management

PWM uses `SecureString` and `SecureBuffer` containers with a zeroizing allocator.

Their protections include:

- Cleansing active storage when `clear()` is called
- Cleansing deallocated storage before allocator release
- Cleansing truncated buffer tails
- Using secure containers for master-password input, generated passwords, decrypted passwords, derived keys, vault keys, and authentication keys
- Passing `std::string_view` at secret APIs where possible to avoid ordinary-string copies
- Clearing the vault key and credential key when the vault is locked or destroyed
- Cleansing legacy migration plaintext and temporary vectors on relevant paths

The implementation uses OpenSSL's `OPENSSL_cleanse` as the zeroization primitive.

This is best-effort process-memory protection. It does not ensure that secret bytes never existed in memory or prevent capture by debuggers, the operating system, hardware, or OpenSSL internals. Secret pages are not locked with OS calls and may be paged.

## 5. Input Validation

Account names are validated as UTF-8 and restricted to 256 bytes for new records. Rejected names include:

- Empty names
- Leading or trailing spaces
- Control characters
- Terminal line separators
- Malformed UTF-8
- Bidirectional override and unsafe formatting controls
- Names over the supported byte limit

Master and stored passwords are restricted to 4,096 bytes, must be non-empty, and cannot contain NUL bytes. Password bytes are otherwise preserved without normalization.

Terminal password input is hidden and bounded. Over-limit input is drained through the line terminator and rejected.

The CLI rejects unknown options, unexpected positional arguments, `--show-pw`, and commands with invalid argument counts.

## 6. Persistence and Locking

Vault and credential writes use temporary files and atomic replacement. Incomplete or failed writes remove temporary files. Reads verify exact or maximum sizes and detect changed/truncated input.

The vault API:

- Starts locked
- Rejects credential reads and writes while locked
- Rejects master-password unlocking with an empty password
- Clears vault and credential keys on lock or destruction
- Reloads credential data after successful unlock
- Requires master-password entry once per CLI credential command

There are no persistent unlocked sessions or public unlock/lock commands.

## 7. Logging and Error Handling

PWM appends structured JSON event records to `%LOCALAPPDATA%\pwm\.logs` for:

- Vault initialization and unlock
- Credential create, retrieve, update, and delete operations
- Clipboard cleanup scheduling and failures
- Command failures

Events do not appear in the interactive console. They use fixed names and do not include account names, passwords, master passwords, or generic user-controlled exception text. User-facing errors remain visible in the console, and failures return non-zero process status.

The event format includes timestamp, level, and event name.

## 8. Windows Access Boundary

PWM stores files in the current Windows user's `%LOCALAPPDATA%\pwm` directory and relies on the inherited Windows profile ACL. It does not implement separate users, roles, or shared-vault authorization.

This protects against direct use by unrelated operating-system profiles only to the extent of Windows ACL and profile isolation. It does not protect against:

- The same Windows account
- Elevated administrators
- Antivirus or endpoint-management software
- Malware that gains equivalent privileges
- Weak or deliberately modified directory permissions

## 9. Clipboard Security

Get, create, and update operations copy passwords to the Windows clipboard and schedule a helper process to clear PWM's copied value after 15 seconds only if the clipboard sequence has not changed.

The helper cannot prevent other applications from observing clipboard data, and cannot guarantee clearing when helper startup, permissions, session state, or other clipboard changes interfere. Clipboard history may preserve values independently.

## 10. Testing and Verification

The CTest suite is configured to run:

- A persistence and CRUD test executable
- Rejection of `--show-pw`
- Rejection of an empty account name
- Rejection of unsupported command-line options

The executable test exercises:

- Save/load round trips
- Create, update, retrieve, and delete operations
- Credential-file tampering and truncation
- Legacy credential migration
- Unsafe legacy account names
- Vault persistence and wrong-master-password handling
- Failed-unlock cleanup
- Vault tampering and truncation
- Account and password validation edge cases
- Secure-memory clearing
- Structured logging shape
- Locked-vault record-access rejection

Date of verification: 2026-12-04.

Observed CTest result:

```text
100% tests passed, 4 tests passed out of 4
Total Test time (real) = 0.78 sec
```

See `docs/test-cases-and-results.md` for the test-case inventory and results.

## 11. Known Security Limitations

1. No independent cryptographic or code audit.
2. PBKDF2-HMAC-SHA-256 uses a fixed 200,000 iterations and is not Argon2id.
3. Account names remain plaintext in the credential file.
4. Clipboard sharing and clipboard history are outside the vault boundary.
5. Memory cleansing is best effort.
6. Filesystem deletion is not physical or secure erasure.
7. Linux support is incomplete and not intended for the current application target.
8. The Windows ACL deployment assumption should be independently verified on target systems.
9. A strong master password is required; the project provides no recovery mechanism.

## 12. Recommendations Before Production Use

- Commission an independent security review and penetration test.
- Use a hardened threat model and production KDF benchmark to select Argon2id or an appropriately sized PBKDF2 configuration.
- Add OS page-locking and crash-dump protections where supported, with careful limits and error handling.
- Design a documented recovery and secure-backup strategy.
- Enforce stronger Windows ACL verification and document inherited-permission risks.
- Reassess clipboard handling and provide an explicit opt-out or platform-specific alternative.
- Add a release attestation and dependency/SBOM process.
- Complete platform support and CI testing for the exact release target.

## 13. Conclusion

PWM implements authenticated encryption, a per-vault derived wrapping key, fresh nonces, file integrity checks, bounded parsing, atomic persistence, secure zeroizing containers, input validation, locked-vault enforcement, and non-secret structured logging. These controls address the project's stated secure-programming scope.

However, PWM remains a course prototype. Memory, clipboard, Windows ACL, deletion semantics, and independent audit constraints prevent it from being described as production-ready.
