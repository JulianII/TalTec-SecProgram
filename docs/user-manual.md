# PWM Password Manager - User Manual

## 1. Purpose

PWM is a Windows command-line password manager for a single local Windows user. It generates, stores, retrieves, updates, and deletes account passwords. PWM encrypts stored passwords and requires the master password for every credential operation.

This is a course project, not a production-ready or independently audited password manager.

## 2. System Requirements

- Windows
- CMake 3.20 or later
- A C++20 compiler
- OpenSSL Crypto
- An interactive console

The application and test executables are built in `build\Release` for a Visual Studio Release configuration.

## 3. Installation and Build

From a configured Visual Studio developer environment:

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 "-DCMAKE_TOOLCHAIN_FILE=$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake --build build --config Release
```

The main executable is `build\Release\pwm.exe`.

## 4. First-Time Setup

Initialize a vault:

```powershell
.\build\Release\pwm.exe --init
```

Enter a master password, then confirm it. The password is hidden while typing.

- Use a strong, unique master password.
- PWM does not provide master-password recovery.
- Vault data is stored under `%LOCALAPPDATA%\pwm`.
- Initialization creates `vault.bin` and later creates `credentials.dat`.

## 5. Commands

| Task | Command |
| --- | --- |
| Initialize the vault | `pwm.exe --init` |
| Retrieve a password, or create it if missing | `pwm.exe "youtube"` |
| Create a generated password | `pwm.exe --create-pw "youtube"` |
| Retrieve a password | `pwm.exe --get-pw "youtube"` |
| Replace a password | `pwm.exe --update-pw "youtube"` |
| Delete a credential | `pwm.exe --delete-pw "youtube"` |
| Delete the vault | `pwm.exe --uninstall` |

Short aliases `-new` and `-get` are accepted for create and retrieve.

## 6. Normal Use

### Create or retrieve a password

```powershell
.\build\Release\pwm.exe --create-pw "youtube"
```

PWM prompts for the master password, generates a 16-character password, stores it, and copies it to the Windows clipboard. It reports success but never prints the password.

Using the shorthand form:

```powershell
.\build\Release\pwm.exe "youtube"
```

retrieves the account password if it exists and generates a new one if it does not.

### Retrieve an existing password

```powershell
.\build\Release\pwm.exe --get-pw "youtube"
```

The password is copied to the clipboard rather than displayed in the console.

### Update a password

```powershell
.\build\Release\pwm.exe --update-pw "youtube"
```

PWM prompts with `Enter new password:` and hides the input while you type. It stores the custom password and copies it to the clipboard. The password must be between 1 and 4,096 bytes and cannot contain a NUL byte.

### Delete one credential

```powershell
.\build\Release\pwm.exe --delete-pw "youtube"
```

### Delete the complete vault

```powershell
.\build\Release\pwm.exe --uninstall
```

PWM verifies the master password and asks the user to type `DELETE`. Typing any different confirmation cancels the operation. The vault and credential files are removed; the `.logs` event history is retained.

## 7. Account and Password Rules

- New account names must contain 1 to 256 UTF-8 bytes.
- Account names cannot start or end with a space.
- Account names cannot contain control characters or unsafe bidirectional formatting characters.
- Master passwords and stored passwords must contain 1 to 4,096 bytes.
- NUL bytes are rejected in passwords.
- Account names should be entered as UTF-8. From a legacy Windows console code page, run `chcp 65001` before entering non-ASCII names.
- Passwords are never written to standard output.
- `--show-pw` is not supported and is rejected.

## 8. Clipboard Behavior

Created, updated, and retrieved passwords are copied to the Windows clipboard.

PWM schedules an automatic cleanup helper to clear PWM's clipboard value after 15 seconds only if the clipboard sequence is unchanged. The cleanup is best effort:

- Another application may read or replace the clipboard.
- Copying another value prevents PWM from clearing it.
- Closing or locking the session may affect the helper process.
- Clipboard history features may retain copied values outside PWM.

Clear the clipboard manually whenever the automatic cleanup is not sufficient.

## 9. Data Storage

On Windows, data is stored in:

```text
%LOCALAPPDATA%\pwm
```

Files:

- `vault.bin`: versioned vault-key envelope
- `credentials.dat`: authenticated, encrypted credential records
- `.logs`: structured operational event records, kept out of the interactive console

Do not edit or rename these files. Deleting or formatting the vault directory also removes PWM access to the vault, but does not recover forgotten master passwords.

## 10. Troubleshooting

| Problem | Recommended action |
| --- | --- |
| `Vault not initialized` | Run `pwm.exe --init`. |
| `Vault is locked` or wrong-password error | Re-enter the correct master password. |
| Master passwords do not match | Re-run initialization and confirm exactly. |
| Unsupported command or option | Check the command list; `--show-pw` is intentionally rejected. |
| Account name rejected | Remove leading/trailing spaces and control or override characters; use UTF-8. |
| Credential file rejected | Do not edit the file manually. Restore an independent backup or reinitialize, subject to data loss. |
| Password not copied | Check whether the Windows clipboard is available and whether the cleanup warning appeared. |

## 11. Security Guidance

- Lock the Windows session when unattended.
- Use a strong master password and do not reuse it.
- Keep only the trusted Windows account able to access `%LOCALAPPDATA%\pwm`.
- Do not run unknown plugins or malware inside the Windows session.
- Keep independent backups where appropriate; backups do not make the master password recoverable.
- Deleting files does not guarantee secure erasure from SSDs or backups.
- Do not use PWM for real credentials until the limitations in the security report are accepted and the project receives independent review.

## 12. Running Tests

From the repository root:

```powershell
ctest --test-dir build -C Release --output-on-failure
```

For a successful build, CTest should report `100% tests passed`.
