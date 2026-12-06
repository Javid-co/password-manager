# Test cases and results

Javid Malikzade, ICS0022 Secure Programming, TalTech, 2026

This document lists the test cases for `pwm` and their results. It covers the automated pytest
suite, a manual run of the real program in a Windows console, static analysis with bandit and
the fuzz tests. The threat IDs (M1, V2, I1 ...) are the ones from [design.md](design.md).

The raw output of the last runs is in [test-results/](test-results/):

- [pytest-windows.txt](test-results/pytest-windows.txt): every test with its result on Windows
- [pytest-linux.txt](test-results/pytest-linux.txt): the same on Linux (WSL Ubuntu)
- [bandit.txt](test-results/bandit.txt): bandit, with and without the `# nosec` comments

## 1. Running the tests

```
pip install -e ".[dev]"
python -m pytest
bandit -r src
```

The tests never touch the real vault in `~/.pwmanager`. Every test gets its own temporary
folder. `conftest.py` replaces `getpass`, `input` and the clipboard with fakes, so the CLI
tests can type passwords and read the clipboard. The fakes also record every secret they hand
to the program, so the memory tests can check that each one was wiped afterwards. The fuzz
tests replace Argon2id with a fast fake, because they test the parsing and not the key
derivation. All other tests use the real Argon2id settings.

## 2. Results

Run on 6 December 2026 on commit `159f290` (the code hasn't changed since, only the docs).

| System | Python | Result |
|---|---|---|
| Windows 11, PowerShell 5.1 | 3.13.7 | 239 passed, 4 skipped |
| Ubuntu 24.04 in WSL 2 | 3.12.3 | 242 passed, 1 skipped |

Skipped tests and why:

- Windows: 2 symlink tests (creating a symlink on Windows needs administrator rights or
  developer mode) and 2 file mode tests (0600 and 0700 only exist on Linux and macOS). On
  Windows the same protection is checked through the ACL tests.
- Linux: the check that the key buffer is locked in RAM only runs on Windows. On Linux `mlock`
  can fail because of a low `RLIMIT_MEMLOCK`, and the program keeps working without it.

bandit 1.9.4 reports no issues. Without the `# nosec` comments it finds 7 low severity issues,
and I checked each one (section 6).

## 3. Test files

| File | Tests | What they cover |
|---|---|---|
| `test_validate.py` | 108 | Every input rule: limits and one over, escape sequences, invisible characters, odd number formats, NFC, bad stored records |
| `test_cli.py` | 33 | Every command, wrong password, passwords never printed, clipboard, bad arguments, no traceback |
| `test_access.py` | 27 | Private files, fixing open permissions, another user's file, symlinks, every record operation when locked or for another user, the vault lock |
| `test_crypto.py` | 18 | Round trip, wrong password, changed ciphertext and header, weak or huge KDF settings, nonce reuse |
| `test_secmem.py` | 18 | Wiping bytes and strings, the key buffer, plaintext wiped after encrypt and decrypt, every typed secret wiped |
| `test_storage.py` | 14 | Atomic save, no temp files left, permissions, bad paths, traversal, symlinks, size limit |
| `test_audit.py` | 12 | JSON lines, key events logged, no secrets in any file, log injection, a broken log doesn't break the program |
| `test_vault.py` | 9 | Create, unlock, change master password, no hash or plaintext on disk |
| `test_fuzz.py` | 4 | About 900 randomly changed vault files, headers and payloads, and deeply nested JSON |
| Total | 243 | |

## 4. Security test cases

Each case says what was tried, what should happen, and what happened. "Pass" means the
automated tests for it passed on both systems, unless the case says it only runs on one.
The test names are in `tests/<file>.py::<test>` form without the `tests/` prefix.

### 4.1 Master password and encryption

| ID | Attack or case | Input | Expected | Result | Tests |
|---|---|---|---|---|---|
| T01 | Wrong master password (M5, M6) | `pwm list` with a wrong password | `could not unlock vault`, exit 1, a WARNING line in the log | Pass | `test_cli::test_wrong_master_password`, `test_audit::test_wrong_password_is_a_warning` |
| T02 | Weak master password (M1) | `pwm init` with `short` | Refused: at least 15 characters | Pass | `test_cli::test_short_master_refused`, `test_validate::test_master_password` (6 cases) |
| T03 | Master password or a hash of it stored on disk (M1) | Create a vault, search the file | Neither is in the file | Pass | `test_vault::test_no_password_hash_or_plaintext_on_disk` |
| T04 | Ciphertext changed (V2) | One bit flipped | Refused | Pass | `test_crypto::test_changed_ciphertext` |
| T05 | Header changed (V2) | Salt replaced with zeros | Refused | Pass | `test_crypto::test_changed_header_salt` |
| T06 | KDF setting changed inside the allowed range (V2) | `time_cost` 3 to 4 | The GCM tag check fails | Pass | `test_crypto::test_raised_kdf_setting_fails_tag_check` |
| T07 | KDF settings lowered to make guessing cheaper (V3) | `time_cost` 1, `memory_cost` 8, `parallelism` 1 | Refused before Argon2id runs | Pass | `test_crypto::test_weak_kdf_settings_refused` (3 cases) |
| T08 | KDF settings raised to use all memory (V3) | `memory_cost` 2^31 KiB | Refused before Argon2id runs | Pass | `test_crypto::test_huge_kdf_settings_refused` |
| T09 | Unknown format or algorithm in the header | `pbkdf2`, `aes-128-cbc`, version 2, bad base64, short salt | Refused | Pass | `test_crypto::test_bad_header_fields` (6 cases) |
| T10 | Extra or missing header keys | `extra` key, no `nonce`, no header, `None`, `[]` | Refused | Pass | `test_crypto::test_extra_or_missing_keys` |
| T11 | Nonce reuse (V4) | Save the same data twice with the same key | Different nonce and ciphertext | Pass | `test_crypto::test_new_nonce_every_save` |
| T12 | Old master password after a change | `change-master`, then the old password | Old one refused, new salt, new one works | Pass | `test_vault::test_change_master`, `test_cli::test_change_master` |
| T13 | Correctly encrypted but wrong contents | Payload with the wrong structure, encrypted with the right key | Refused | Pass | `test_vault::test_bad_payload_shape_refused`, `test_fuzz::test_correctly_encrypted_but_wrong_contents` (200 cases) |

### 4.2 The vault file

| ID | Attack or case | Input | Expected | Result | Tests |
|---|---|---|---|---|---|
| T14 | Damaged vault file | 400 random changes: flipped bits, cut and inserted bytes, truncated and doubled files | Only our own errors, never a crash or traceback | Pass | `test_fuzz::test_random_changes_to_the_file` |
| T15 | Header values with the wrong type | 300 random changes (`None`, `True`, `-1`, `2**64`, lists, missing keys) | Only our own errors | Pass | `test_fuzz::test_random_changes_to_the_header` |
| T16 | Deeply nested JSON | 200 000 `[` and `]` | `could not unlock vault`, no `RecursionError` | Pass | `test_fuzz::test_deep_nesting` |
| T17 | File that isn't JSON | Bytes `ff fe` and text | `could not unlock vault` | Pass | `test_storage::test_garbage_file` |
| T18 | Huge file | File over the size limit | Refused before it's read into memory | Pass | `test_storage::test_too_large` |
| T19 | Crash while saving (V6) | A save that fails half way | Old vault unchanged, no temp file left | Pass | `test_storage::test_failed_write_keeps_old_vault`, `test_storage::test_no_temp_files_left` |
| T20 | Symlink attack (V7) | `vault.json` is a link to another file | Refused, the other file is unchanged | Pass on Linux, skipped on Windows (no symlink rights) | `test_storage::test_symlink_vault_refused`, `test_access::test_open_private_refuses_symlink` |
| T21 | Path traversal (I2) | `a/../vault.json`, `vault.txt`, `..\..\secret.txt` | `..` is resolved before the check, paths not ending in `.json` refused | Pass | `test_storage::test_traversal_is_resolved`, `test_cli::test_bad_vault_path`, manual run step 12 |
| T22 | Bad characters in the vault path | NUL, ESC, U+202E, newline, 5000 characters | Refused | Pass | `test_storage::test_bad_paths` (4), `test_validate::test_bad_vault_path_characters` (3) |
| T23 | Overwriting a vault (I6) | `pwm init` when a vault exists | Refused | Pass | `test_cli::test_init_twice_refused`, `test_vault::test_init_does_not_overwrite` |

### 4.3 Input validation

| ID | Attack or case | Input | Expected | Result | Tests |
|---|---|---|---|---|---|
| T24 | Path and shell characters in entry names (I1) | `../x`, `a/b`, `a\b`, `$(id)`, `` `id` ``, `a\|b`, `a;b`, NUL, newline, `é`, 65 characters | Refused | Pass | `test_validate::test_bad_names` (18), `test_cli::test_bad_entry_names` (6) |
| T25 | Terminal escape sequences | Username `red\x1b[31m`, `user\x1b[2J` | Refused | Pass | `test_validate::test_bad_usernames`, `test_cli::test_control_characters_refused` |
| T26 | Look-alike text | U+202E right-to-left override, U+200B zero-width space, U+FEFF | Refused | Pass | `test_validate::test_bad_usernames`, `test_validate::test_bad_names` |
| T27 | Odd number formats for `--length` | `" 20"`, `2_0`, `+20`, `1e3`, `0x10`, `20.0`, Arabic-Indic digits, 7, 129 | Refused | Pass | `test_validate::test_bad_lengths` (18), `test_cli::test_bad_lengths` (8) |
| T28 | Too long input | 257-character username, 1025-character notes, 2000 characters | Refused, the 2000 characters before normalising | Pass | `test_validate::test_bad_usernames`, `test_validate::test_notes_limit` |
| T29 | Same text written two ways | `e` + combining accent | Stored as NFC, length counted after normalising | Pass | `test_validate::test_text_is_normalised_to_nfc`, `test_validate::test_length_counted_after_normalising` |
| T30 | Bad records inside a decrypted vault | Wrong types, ESC in a username, bad timestamps, extra fields, `../x` as a name | Vault refused | Pass | `test_validate::test_bad_records` (7), `test_validate::test_missing_field_and_bad_name` |
| T31 | Skipping the CLI | Calling `Vault.add` and `Vault.update` directly with bad input | Still refused | Pass | `test_validate::test_vault_validates_without_the_cli` |

### 4.4 Secrets in memory

| ID | Attack or case | Input | Expected | Result | Tests |
|---|---|---|---|---|---|
| T32 | Key left in memory (R1) | Lock the vault | Key buffer is all zeros | Pass | `test_vault::test_lock_wipes_key`, `test_secmem::test_secret_bytes_wipe` |
| T33 | Entries left in memory (R1) | Lock the vault | Name, username, password and notes strings are all zeros | Pass | `test_secmem::test_lock_wipes_every_stored_string` |
| T34 | Typed secrets left in memory | `add` and `change-master` | All 6 typed secrets are zeros afterwards | Pass | `test_secmem::test_cli_wipes_every_typed_secret` |
| T35 | Master password after a failed unlock | Wrong password | Wiped | Pass | `test_secmem::test_cli_wipes_master_after_wrong_password` |
| T36 | Copies made by the crypto code | Derive a key, encrypt, decrypt | Encoded password, JSON text and plaintext bytes are zeros | Pass | `test_secmem::test_derive_key_wipes_the_encoded_password`, `test_secmem::test_encrypt_and_decrypt_wipe_the_plaintext` |
| T37 | Key written to the page file (R1) | New key buffer | Locked in RAM with `VirtualLock` | Pass on Windows, skipped on Linux (memory lock limit) | `test_secmem::test_secret_bytes_locked_in_ram_on_windows` |
| T38 | Key shown or saved by accident | `repr()`, `str()`, `pickle` | Hidden, pickling refused | Pass | `test_secmem::test_secret_bytes_hides_content` |

### 4.5 Access control

| ID | Attack or case | Input | Expected | Result | Tests |
|---|---|---|---|---|---|
| T39 | Vault owned by another user (A1) | Owner changed (faked in the test) | `belongs to another user`, exit 1 | Pass | `test_access::test_vault_of_another_user_is_refused`, `test_access::test_file_of_another_user_is_refused` |
| T40 | Record operation on a locked vault (A3) | All 8 operations after `lock()` | Refused: the vault is locked | Pass | `test_access::test_record_operations_refused_when_locked` (8) |
| T41 | Record operation by a different OS user (A3) | All 8 operations with another current user | Refused | Pass | `test_access::test_record_operations_refused_for_another_user` (8) |
| T42 | Other users reading our files (A2) | Vault, lock file and log after `add` | Owner only (0600, or an ACL with one entry) | Pass | `test_access::test_all_vault_files_are_private`, `test_access::test_new_file_is_private` |
| T43 | Old vault with open permissions (A2) | A vault written the Checkpoint 2 way | Permissions fixed and logged | Pass | `test_access::test_old_vault_with_open_permissions_is_fixed`, `test_access::test_too_open_file_is_fixed` |
| T44 | Two commands at the same time (A4) | Second unlock while the first is open | Refused: being used by another pwm command | Pass | `test_access::test_second_command_cannot_use_the_vault_at_the_same_time` |

### 4.6 Logging and errors

| ID | Attack or case | Input | Expected | Result | Tests |
|---|---|---|---|---|---|
| T45 | Secrets in the log (L1) | Every command once, then search the log and every other file in the folder | None of the 8 secrets in the log, none of 6 in the other files | Pass | `test_audit::test_no_secret_is_ever_written_to_the_log` |
| T46 | Log injection (L3) | `x"}\n{"event":"vault.unlock","outcome":"ok` as a value | Still one line, value written as `invalid` | Pass | `test_audit::test_log_injection_is_not_possible`, `test_audit::test_field_values_must_match_their_pattern` |
| T47 | Logging something new by mistake | Unknown event, unknown field `name="github"` | `ValueError` (a bug the tests catch) | Pass | `test_audit::test_unknown_event_or_field_is_a_bug` |
| T48 | Internal details in an error (L2) | An exception with a secret in its message | `error: unexpected error`, no traceback, only the class name in the log | Pass | `test_cli::test_no_traceback_on_unexpected_error`, `test_audit::test_unexpected_error_logs_only_the_type`, `test_audit::test_library_error_message_is_not_shown` |
| T49 | Broken log file | A folder where the log file should be | The command works and prints nothing extra | Pass | `test_audit::test_logging_problems_never_break_the_program` |
| T50 | Missing events | Every command | 13 expected event and outcome pairs in the log | Pass | `test_audit::test_key_events_are_logged` |

### 4.7 Interface

| ID | Attack or case | Input | Expected | Result | Tests |
|---|---|---|---|---|---|
| T51 | Password shown on screen (I3) | `add`, `get`, `add --generate`, `generate` | The password never appears in the output | Pass | `test_cli::test_add_and_get_never_prints_password`, `test_cli::test_add_generate`, `test_cli::test_generate_copies_not_prints` |
| T52 | Password left on the clipboard (I4) | `get --copy` | Cleared after the timeout, but not if the user copied something else | Pass | `test_cli::test_get_copy_puts_password_on_clipboard_then_clears`, `test_cli::test_clipboard_left_alone_if_user_copied_something_else` |
| T53 | Predictable or weak generated passwords (I5) | `generate_password(8)` 50 times | Right length and all 4 character classes (the code uses `secrets`, not `random`) | Pass | `test_cli::test_generated_password_has_all_classes` |
| T54 | Deleting by mistake (I6) | `delete`, answer `n` | Nothing deleted | Pass | `test_cli::test_delete_needs_confirmation` |

## 5. Manual run in a real console

The automated CLI tests use a fake `getpass`. To check the real program,
`tools/console_check.py` runs it in a Windows pseudo console (ConPTY, through the `pywinpty`
package), where `getpass` reads from a real console just like when you type. It works in a new
temporary home folder, so it never touches a real vault, and it checks the result of every step
in the table below. It only works on Windows:

```
pip install pywinpty
python tools\console_check.py
```

Last run on 6 December 2026 with the code from commit `159f290`, Python 3.13.7 on Windows 11.
All 18 steps passed.

| Step | What I did | What happened |
|---|---|---|
| 1 | `pwm init`, master password typed twice | `Created a new vault at ...`. The prompts didn't echo anything. |
| 2 | `pwm add github`, password typed twice | `Added 'github'.` |
| 3 | `pwm add email --generate --length 24` | `Added 'email'.` The password wasn't shown. |
| 4 | `pwm list` | Names and usernames, `2 entries`, no passwords |
| 5 | `pwm get github` | `password:  ******** (hidden, use --copy)` |
| 6 | `pwm list` with a wrong master password | `error: could not unlock vault` after about 3 seconds (the 2 second delay, Argon2id and starting Python) |
| 7 | `pwm add "my bank!"` | Refused by the name rule, exit code 2 |
| 8 | `pwm generate --length 4` | `length must be a whole number from 8 to 128`, exit code 2 |
| 9 | `pwm add github` again | `an entry called 'github' already exists (use update)` |
| 10 | `pwm update github`, new notes | `Updated 'github'.` |
| 11 | `pwm delete email`, answered `n` | `Nothing deleted.` |
| 12 | `pwm --vault ..\..\secret.txt list` | `error: vault path must end in .json` |
| 13 | Changed one character of the ciphertext in `vault.json`, then `pwm list` | `error: could not unlock vault` |
| 14 | Set `memory_cost` to 1024 in the header, then `pwm list` | `error: could not unlock vault` |
| 15 | Put the original file back, `pwm list` | Opens again, `2 entries` |
| 16 | `pwm change-master`, then `pwm list` with the old and the new password | Old one refused, new one works |
| 17 | `icacls vault.json` | One entry only: the current user with full control `(F)` |
| 18 | Searched `vault.json`, `vault.json.lock` and `pwm.log` for both master passwords, the entry password, the notes, both usernames and the entry name, in UTF-8 and UTF-16 | Nothing found |

The log had one JSON line for each event, for example:

```
{"ts": "2026-12-05T22:22:34.178Z", "level": "WARNING", "event": "vault.unlock", "outcome": "fail", "reason": "bad_password_or_changed_file", "command": "list", "user": "S-1-5-21-...-1001", "pid": 32808}
```

(The Windows user SID is shortened here.)

## 6. Static analysis

`bandit -r src` reports no issues. With `--ignore-nosec` it shows the 7 low severity findings
that I checked and marked with a `# nosec` comment and a reason:

| Finding | Where | Why it's fine |
|---|---|---|
| B404 import of `subprocess` | `clipboard.py:12` | Only used for the Linux and macOS clipboard tools |
| B603 `subprocess` call (2 times) | `clipboard.py:144`, `clipboard.py:159` | The command is always one of the fixed lists in `_tools()`, there is no shell, and the password goes through stdin, not the command line |
| B105 hard-coded password | `validate.py:36` | It's the length limit `"password": 1024`, not a password |
| B110 `try/except/pass` (3 times) | `audit.py:112`, `secmem.py:125`, `vault.py:148` | A broken log must not stop a command or print a traceback, and `__del__` must never raise |

## 7. Fuzzing

`test_fuzz.py` takes a valid vault and changes it at random with a fixed seed, so a failure can
be repeated:

- 400 changes to the raw file: flipped bits, deleted and inserted bytes, cut and doubled files
- 300 changes to the header: wrong types, huge numbers, missing and extra keys
- 200 payloads that are correctly encrypted with the right key but have the wrong structure
- one file with 200 000 levels of nested brackets

The only allowed results are that the vault opens or that one of the program's own errors comes
out. Anything else (`KeyError`, `TypeError`, `RecursionError` ...) would end as "unexpected error"
and is a bug.

## 8. Problems found and fixed during the project

- The fuzz test found that deeply nested JSON made `json.loads` raise `RecursionError`. That
  isn't a JSON error, so it ended up as "unexpected error". `storage.py` now catches it and says
  `could not unlock vault` like for any other broken file (T16).
- `int()` accepts `" 20"`, `"2_0"`, `"+20"` and Arabic-Indic digits, so using it alone for
  `--length` let odd input through. The text is now checked with a regular expression first
  (T27).
- On Windows, vaults made by the Checkpoint 2 version kept the ACL that Windows gives every new
  file, so other users on the computer could read them. `access.py` now makes every file private
  and fixes old ones (T42, T43).
- At Checkpoint 2 the strings with passwords couldn't be wiped. `secmem.py` now overwrites them
  in place, and the vault keeps its own copies so wiping can't change a string other code still
  uses (T33, T34).
- NIST SP 800-63B-4 (2025) asks for at least 15 characters when a password is the only factor.
  The master password minimum was 12, so I raised it to 15 (T02).
