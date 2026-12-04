# Test Cases and Results - PWM Password Manager

## 1. Test Environment

- Platform: Windows
- Build configuration: Release
- Test command: `ctest --test-dir build -C Release --output-on-failure`
- Verification date: 2026-12-04
- Result: 100% passed; 4 tests passed out of 4

## 2. Automated CTest Registration

| ID | Test | Method | Expected Result | Actual Result |
| --- | --- | --- | --- | --- |
| TC-01 | `credential_storage_tests` | Run the credential storage executable | All in-process test functions complete successfully | Pass |
| TC-02 | `show_password_option_rejected` | Invoke PWM with `--get-pw sample-account --show-pw` | Process rejects the unsupported option with failure status | Pass |
| TC-03 | `empty_account_rejected` | Invoke PWM with `--get-pw ""` | Process rejects the empty account name | Pass |
| TC-04 | `unsupported_option_rejected` | Invoke PWM with `--init --unsupported` | Process rejects the unsupported option | Pass |

## 3. Credential Storage Test Cases

| ID | Area | Test | Expected Security or Functional Result | Result |
| --- | --- | --- | --- | --- |
| CS-01 | Persistence | Store, save, reload, retrieve, and decrypt a credential | Recovered password equals the original password | Pass |
| CS-02 | CRUD | Update and reload a credential | Replacement password persists and is recoverable | Pass |
| CS-03 | CRUD | Delete and reload a credential | Deleted account no longer exists | Pass |
| CS-04 | Integrity | Flip a byte in an existing credential file | Authentication failure is detected and load is rejected | Pass |
| CS-05 | Truncation | Remove the final byte from a credential file | Load is rejected | Pass |
| CS-06 | State safety | Attempt a truncated load over existing in-memory credentials | Existing state remains intact | Pass |
| CS-07 | Legacy migration | Load a legacy credential and save in version 2 format | Legacy password is recovered and no longer appears as plaintext | Pass |
| CS-08 | Legacy validation | Load a legacy record containing an ESC character in the account name | Legacy load is rejected | Pass |
| CS-09 | State safety | Attempt unsafe legacy migration over existing credentials | Existing state remains intact | Pass |
| CS-10 | Vault | Initialize, unlock with wrong password, unlock with correct password, and persist a credential | Wrong password is rejected; correct password succeeds | Pass |
| CS-11 | Vault cleanup | Fail credential unlock after tampering the credential file | Vault remains locked | Pass |
| CS-12 | Vault format | Verify vault magic, version, and exact file size | Vault uses the versioned 88-byte format | Pass |
| CS-13 | Vault tampering | Flip a byte in the vault envelope | Unlock is rejected | Pass |
| CS-14 | Vault truncation | Remove a byte from the vault envelope | Unlock is rejected | Pass |

## 4. Validation Test Cases

| ID | Input/Area | Test | Expected Result | Result |
| --- | --- | --- | --- | --- |
| VA-01 | Account | Valid ASCII account | Accepted | Pass |
| VA-02 | Account | Valid UTF-8 café account | Accepted | Pass |
| VA-03 | Account | 256-byte account name | Accepted | Pass |
| VA-04 | Account | Empty account name | Rejected | Pass |
| VA-05 | Account | Leading-space account name | Rejected | Pass |
| VA-06 | Account | Newline in account name | Rejected | Pass |
| VA-07 | Account | Malformed UTF-8 | Rejected | Pass |
| VA-08 | Account | 257-byte account name | Rejected | Pass |
| VA-09 | Password | Valid password | Accepted | Pass |
| VA-10 | Password | Empty password | Rejected | Pass |
| VA-11 | Password | Embedded NUL in password | Rejected | Pass |
| VA-12 | Password | Password longer than 4,096 bytes | Rejected | Pass |
| VA-13 | Credential manager | Store with empty account name | Rejected | Pass |
| VA-14 | Credential manager | Store with empty password | Rejected | Pass |
| VA-15 | Credential manager | Update missing account with empty password | Rejected | Pass |

## 5. Memory and Logging Test Cases

| ID | Area | Test | Expected Result | Result |
| --- | --- | --- | --- | --- |
| ML-01 | Memory | Zeroize a 16-byte byte array | Every byte becomes zero | Pass |
| ML-02 | Secure container | Clear `SecureString` | Container becomes empty | Pass |
| ML-03 | Secure container | Clear `SecureBuffer` | Container becomes empty | Pass |
| ML-04 | Logging | Capture a fixed structured event | Output starts with timestamp JSON and includes only approved fields | Pass |
| ML-05 | Logging | Search event text for `password` | No secret field or secret value is logged | Pass |

## 6. Locked-Vault Test Cases

| ID | Operation | Expected Result | Result |
| --- | --- | --- | --- |
| LV-01 | Store credential while locked | Rejected | Pass |
| LV-02 | Retrieve credential while locked | Rejected | Pass |
| LV-03 | Update credential while locked | Rejected | Pass |
| LV-04 | Delete credential while locked | Rejected | Pass |
| LV-05 | Check credential existence while locked | Rejected | Pass |
| LV-06 | List accounts while locked | Rejected | Pass |
| LV-07 | Unlock with an empty master password | Rejected | Pass |
| LV-08 | Access credential after correct unlock and lock | Rejected | Pass |

## 7. Test Execution Evidence

```text
Test project C:/Users/User/Documents/projects/TalTec-SecProgram/build
    Start 1: credential_storage_tests
1/4 Test #1: credential_storage_tests .........   Passed    0.49 sec
    Start 2: show_password_option_rejected
2/4 Test #2: show_password_option_rejected ....   Passed    0.09 sec
    Start 3: empty_account_rejected
3/4 Test #3: empty_account_rejected ...........   Passed    0.02 sec
    Start 4: unsupported_option_rejected
4/4 Test #4: unsupported_option_rejected ....   Passed    0.02 sec

100% tests passed out of 4
Total Test time (real) = 0.78 sec
```

## 8. Results Summary

All registered CTest cases passed on 2026-12-04. The suite confirms core persistence, tamper detection, vault locking, input rejection, secure clearing, logging, legacy migration, and the three CLI rejection cases.

The suite does not cover privileged-adversary memory capture, physical storage erasure, clipboard-security guarantees, independent cryptographic review, or all Windows ACL configurations.
