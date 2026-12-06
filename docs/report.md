---
title: Secure Command-Line Password Manager
author: Javid Malikzade
student_code:
type: Project report, ICS0022 Secure Programming
lecturer_label: Lecturer
lecturer: Ali Ghasempour
lecturer_degree:
place_year: Tallinn 2026
---

# Author's declaration of originality

I hereby certify that I am the author of this report. All the used materials, references to the literature and the work of others have been referred to, and the use of AI tools is described in section 2.1. This report has not been presented for examination anywhere else.

Author: Javid Malikzade

06.12.2026

# Abstract

This report describes pwm, a password manager that runs on the command line. It was made as the
semester project of the course ICS0022 Secure Programming. pwm keeps a person's usernames,
passwords and notes in one encrypted file, the vault, which is opened with a master password.
The aim of the project is to use the topics of the course in one small but complete program:
threat modelling, safe file handling, input validation, error handling and logging, protecting
secrets in memory, access control, and static and dynamic analysis.

pwm is written in Python. The key is derived from the master password with Argon2id, and the
vault is encrypted with AES-256-GCM. The readable header of the vault is authenticated as well.
No hash of the master password is stored, because the vault only opens if the authentication tag
is correct. The program never prints a password, checks every input field, keeps the key in a
buffer that's locked in RAM and overwritten after use, makes its files private to the current
user on Linux and Windows, and writes an audit log that can't contain secrets.

The security analysis is based on a threat model with 31 threats. The program is tested with 243
automated tests, 54 security test cases, a fuzz test, static analysis with Bandit and runs of the
real program in a console on Windows and Linux. None of the tests fail. The risks that remain come mostly
from Python itself, which can't guarantee that every copy of a secret is removed from memory.

The report is in English and contains 23 pages of text, 4 chapters, 7 figures, 8 tables.

# List of abbreviations and terms

- AAD: Additional authenticated data, data that GCM checks but doesn't encrypt
- ACE: Access control entry, one entry in an ACL
- ACL: Access control list
- AES: Advanced Encryption Standard
- Argon2id: A memory-hard function that derives a key from a password
- ASCII: American Standard Code for Information Interchange
- CLI: Command-line interface
- ConPTY: Windows pseudo console
- CPython: The standard Python interpreter, written in C
- CWE: Common Weakness Enumeration
- DACL: Discretionary access control list, the list of who may use a file on Windows
- GCM: Galois/Counter Mode, an encryption mode that also detects changes
- JSON: JavaScript Object Notation
- KDF: Key derivation function
- KiB: Kibibyte, 1024 bytes
- Master password: The one password that opens the vault
- MiB: Mebibyte, 1024 KiB
- NFC: Normalization Form C, a standard form for Unicode text
- NIST: National Institute of Standards and Technology
- Nonce: Number used once, here the 12-byte GCM initialisation vector
- OWASP: Open Worldwide Application Security Project
- pty: Pseudo terminal
- RFC: Request for Comments, a document series with internet standards
- Salt: Random value mixed into the key derivation, so the same password gives different keys
- SID: Security identifier, the ID of a user account on Windows
- uid: User ID on Linux
- UTF-8: The most common way to store Unicode text as bytes
- Vault: The encrypted file with all entries
- WSL: Windows Subsystem for Linux

# Table of contents

<!-- toc -->

# List of figures

<!-- list-of-figures -->

# List of tables

<!-- list-of-tables -->

# 1 Introduction

Most people have dozens of accounts, and reusing one password for all of them is the usual way
they get broken into. A password manager solves this by remembering a different strong password
for every account. That also makes it worth attacking: one file holds everything, so a mistake
in the encryption, in the file handling or in the way secrets are kept in memory exposes all of a
person's accounts at once.

The ICS0022 project instructions [1] give two options, a file encryption tool and a password
manager. I chose the password manager. The instructions ask for secure storage of credentials, a
master password, secure memory handling, input validation and sanitization, an interface that
never shows passwords, per-user access control and secure error handling with structured logging.
The result is pwm, a command-line password manager for one person on their own computer. It can
create a vault, add, show, list, change and delete entries, generate random passwords and change
the master password.

The goals of the project were:

- encrypt everything in the vault with a modern, well-reviewed scheme and no self-made crypto
- open the vault only with the right master password and never store the password
- keep secrets in memory for as short a time as possible and overwrite them afterwards
- check every input field, including the records read back from the vault
- never print a password, and clear the clipboard after a password was copied
- make sure only the owner of the vault can use it, on Linux and on Windows
- log the important events without ever logging a secret, and show no internal details in errors
- test all of this, including attacks on the vault file

The project follows the topics of the course: threat modelling (Week 2), safe file handling
(Week 3), input validation (Week 4), error handling and logging (Week 9), protecting secrets
(Week 10), multi-user systems (Week 11) and static and dynamic analysis (Week 12).

Some things are out of scope on purpose. pwm doesn't sync between devices, has no browser
extension or graphical interface, and a vault belongs to one person. It also doesn't try to
protect against malware running as the same user, keyloggers, or someone with administrator or
root rights, because a program on the same computer can't defend against them.

Chapter 2 describes how each part of pwm works and which security techniques it uses. Chapter 3
is the security analysis: the threat model, the vulnerabilities and their mitigations, the tests
and their results, and the risks that remain. Chapter 4 sums up the results and what I learned.
Appendix 1 lists all security test cases. The repository also has a user manual
(`docs/user-manual.md`), the design document with the full threat model (`docs/design.md`) and
the test documentation with the raw test output (`docs/testing.md`).

# 2 Implementation

This chapter starts with the tools and the way the project was made. After that it goes through
the parts of the program in the order a command uses them.

## 2.1 Tools and working method

pwm is written in Python and needs version 3.10 or newer. I chose Python because it lets me spend
the time on the security parts and not on memory management. Buffer overflows, off-by-one errors
and missing string terminators, which made up a big part of the memory bugs in the lectures,
can't happen in normal Python code. The downside is that Python gives less control over memory,
so it's hard to remove a secret completely (section 2.6).

The program uses two libraries. `cryptography` provides AES-256-GCM through its `AESGCM` class
[2]. `argon2-cffi` provides Argon2id [3]. Everything else comes from the
standard library: `secrets` for random values, `getpass` for hidden prompts, `json`, `argparse`,
`ctypes` and `logging`. I didn't write any cryptographic code myself. For testing I used pytest,
Bandit for static analysis [4] and pywinpty to drive the program in a Windows console
[5].

The project was built in the steps the course asks for. Checkpoint 1 was the design document with
the architecture, the threat model and the vault format, and the README. Checkpoint 2 added the
working program with encryption, the master password and the commands. Checkpoint 3 added full
input validation, access control, the audit log, memory wiping and most of the tests. For the
final version I raised the master password minimum to 15 characters, wrote the user manual and
the test documentation, added a script that tests the real program in a console, and wrote this
report. The commit history in the repository shows these steps.

Generative AI was used as a development tool in this project, as the School of Information
Technologies guidelines for using sources require it to be declared. I used Claude (Anthropic,
Claude Opus 5.5 model) through the Claude Code tool [6], which works directly in the project folder.

I chose the project and set its requirements, and the work was done step by step for each
checkpoint. For each step I decided what had to be built and which security measures to use, and
Claude was used to write the code, tests and documentation for it, to explain library functions and
error messages, and to run the tests on Windows and Linux. I then reviewed and tested the code and
had it changed where something was wrong or unclear. For the final version Claude also helped write
the first version of this report, the user manual and the test documentation. The commits for
Checkpoints 2 and 3 are marked with a `Co-Authored-By: Claude` line.

The design decisions, the analysis of the results and the final content of the code and this report
are my responsibility.

Everything was tested on two systems: Windows 11 with Python 3.13 and Ubuntu 24.04 in WSL 2 with
Python 3.12. The test results in chapter 3 are from 6 December 2026.

## 2.2 Structure of the program

The code is in `src/pwmanager/`. It has 10 modules plus the small `__init__.py` and `__main__.py`,
about 2000 lines in all, of which 1592 are lines of code without comments and blank lines (as
counted by Bandit). Table 1 shows what each module does.

Table 1. Modules of pwm.

| Module | What it does |
|---|---|
| `cli.py` | Commands, prompts, error handling at the top level |
| `vault.py` | Creating, unlocking and locking the vault, and every record operation |
| `crypto.py` | Argon2id, AES-256-GCM and the checks on the vault header |
| `storage.py` | Reading and writing the vault file, the vault lock |
| `validate.py` | The rules for every input field |
| `access.py` | File owner and permission checks on Linux and Windows |
| `audit.py` | The audit log |
| `secmem.py` | The locked key buffer and wiping secrets |
| `clipboard.py` | Copying to the clipboard and clearing it |
| `errors.py` | `PwmError`, the base class of the program's own errors |

Figure 1 shows how the parts work together. The project instructions ask for an encryption
module, a user management module and a storage layer. In pwm these are `crypto.py`, `vault.py`
and `storage.py`. The dashed lines are trust boundaries: everything typed in, everything read
from disk and everything put on the clipboard crosses one.

![Architecture of pwm](figures/architecture.svg)

Figure 1. Architecture of pwm, with the data flow and the trust boundaries.

Every command that opens the vault goes the same way. The CLI checks the arguments and asks for
the master password at a hidden prompt. `Vault.unlock` takes the vault lock, reads the file,
checks that it belongs to the current user, derives the key and decrypts the entries. The command
then runs inside a `with` block. When the block ends, the vault is locked again: the key and every
field are overwritten and the file lock is released. Each command is a separate process, so the
secrets only exist for the few seconds one command takes.

## 2.3 Encryption and the vault format

The key is derived from the master password with Argon2id. It's a memory-hard function: every
guess needs a lot of memory, which makes guessing on graphics cards and special hardware
expensive. pwm uses 3 iterations, 64 MiB of memory and 4 lanes, a 16-byte random salt and a
32-byte output. These are exactly the settings that RFC 9106 calls the second recommended option,
"a uniformly safe option" when less memory is available [7, Sec. 4]. They are also well
above the OWASP minimum for Argon2id of 19 MiB and 2 iterations [8].

The entries are turned into JSON and encrypted with AES [9] with a 256-bit key in
Galois/Counter Mode [10]. GCM gives confidentiality and integrity together: decryption fails if
even one bit of the ciphertext or of the associated data was changed. Figure 2 shows the whole
scheme.

![Key derivation and encryption](figures/crypto.svg)

Figure 2. How the key is derived and how the entries are encrypted.

A new random 12-byte nonce is made with `os.urandom` on every save. GCM must never use the same
nonce twice with the same key. If it does, an attacker can recover the authentication key and
forge messages, and Böck et al. found real servers where this happened [11]. NIST allows random
96-bit nonces for at most 2<sup>32</sup> encryptions with one key [10, Sec. 8.3]. Every
save is one encryption, so a vault would need billions of saves to get near that limit, and
changing the master password makes a new key anyway.

The vault is one JSON file with a readable header and the ciphertext. Figure 3 shows a real vault
made during the tests. The header holds the format name, the version, the KDF settings, the salt
and the nonce. None of these are secret, but they have to stay unchanged, so the header is passed
to GCM as associated data. To get the same bytes every time, the header is serialised with sorted
keys and no spaces. Changing anything in the header makes decryption fail. The entry names are
inside the ciphertext too, so the file doesn't show which accounts someone has. Only the file size
gives a rough idea of how many entries there are.

```json
{
  "header": {
    "format": "pwm-vault",
    "version": 1,
    "kdf": "argon2id",
    "kdf_params": {
      "time_cost": 3,
      "memory_cost": 65536,
      "parallelism": 4
    },
    "salt": "tsDWV6CUVCxegKkxUKVrWA==",
    "cipher": "aes-256-gcm",
    "nonce": "q8Xwk0Q9CV1QodN9"
  },
  "ciphertext": "aP9BF3bOC00LUQiFyocHXVK0K2mfSozBjcjOyPvqqT5DpQVnX6uu...vcUq"
}
```

Figure 3. A vault file with two entries (the ciphertext is shortened).

The header is checked strictly before Argon2id runs. It must have exactly the expected keys, the
known format, version and algorithms, and a salt and nonce of the right length. The KDF settings
must be between a minimum and a maximum. The minimum is the default setting itself, so nobody can
edit the header to make guessing cheaper. The maximum (20 iterations, 1 GiB, 16 lanes) stops a
changed header from making the program use all the memory of the computer. A wrong setting inside
the allowed range is still caught, because the header is associated data and the tag check fails.

## 2.4 Master password and authentication

The project instructions say that the master password should be stored securely with a hashing
method such as bcrypt, never in plaintext [1]. pwm doesn't store the master password or any
hash of it at all. The password goes through Argon2id, which is itself a
password hashing function, and the result is the key. The key isn't stored either. The program
knows the password was right when GCM decryption succeeds, because a wrong password gives a wrong
key and the tag check fails. A separately stored hash would only give an attacker a second target
to attack. OWASP recommends Argon2id first and bcrypt only for legacy systems, and it points out
that bcrypt only uses the first 72 bytes of a password [8].

A wrong password and a changed file give the same message, "could not unlock vault". A different
message would tell an attacker which one happened, which is the weakness CWE-204 describes
[12].

The master password must be 15 to 1024 characters long. NIST SP 800-63B-4 says that a password
used as the only authentication factor must have at least 15 characters [13, Sec. 3.1.1.2]. The master password is the only thing protecting the vault, so this applies. Until
the final version the minimum was 12. I raised it after reading the new NIST guideline. There are
no other rules like "one digit and one symbol", because NIST says such rules shouldn't be used.

The password is only read with `getpass`, which doesn't show what's typed [14]. There's no
option to give it as an argument, because arguments end up in the shell history and can be seen
in the process list. After a wrong password the program waits 2 seconds before it answers, and
the failure goes to the log. That only slows down guessing at the prompt. Someone with a copy of
the file guesses offline, where only Argon2id slows them down.

`change-master` decrypts the vault with the old password, makes a new salt and a new key and
encrypts everything again. After that the old password doesn't open the vault anymore.

## 2.5 Storing the vault file

The vault is always saved atomically. The data goes to a temporary file in the same folder,
which is made with `tempfile.mkstemp`. It creates the file with `O_EXCL`, so it can't open a file
or link someone else put there, and only the owner can read it [15]. The file is made
private before anything is written to it, flushed to disk with `fsync`, and then moved over the
old vault with `os.replace`. On POSIX systems that rename is atomic [16], so a crash at any
point leaves either the old vault or the new one, never half of each. On Linux the folder is
synced too, so the rename itself is on disk.

Symlinks are refused. Before the vault is opened, the path is checked with `os.lstat`, and on
Linux the file is opened with `O_NOFOLLOW`, which fails if the last part of the path is a link
[17]. This stops the link-following attack from CWE-59, where someone replaces the vault with
a link to another file [18]. The vault may be at most 10 MiB. The reader reads one byte more
than that, so a file that grew after the check is still refused.

While a command uses the vault, it holds an exclusive lock on `vault.json.lock`, with `flock` on
Linux and `msvcrt.locking` on Windows. Without the lock, two commands started at the same time
could both load the vault, and the second save would remove what the first one added. A second
command now gets "the vault is being used by another pwm command".

## 2.6 Memory handling

In Python, `bytes` and `str` objects can't be changed, and the garbage collector frees memory
without clearing it. A password that was decrypted or typed in can stay in memory long after the
program stopped using it. That's the weakness CWE-226 describes [19]. Python has no
function to wipe a string, so I did what's possible.

The key is kept in a `SecretBytes` object: one fixed `bytearray` with a `ctypes` view over the
same memory, so its address never changes. Its memory is locked in RAM with `VirtualLock` on
Windows or `mlock` on Linux. Microsoft's documentation says locked pages are "guaranteed not to be
written to the pagefile while they are locked" [20], and `mlock` keeps memory from
being paged to the swap area [21]. When the vault is locked, the buffer is overwritten with
`ctypes.memset`. `SecretBytes` also hides its content in `repr()` and can't be pickled, so the
key can't end up in a log or a file by accident.

Argon2id is called through the low-level C function `argon2_hash` from `argon2-cffi`, which writes
the key straight into the `SecretBytes` buffer. The usual `hash_secret_raw` would return the key
as a new `bytes` object that can't be wiped.

For the other secrets, `secmem.wipe()` overwrites `bytes` and `str` objects in place. In CPython
the characters of a compact ASCII string are stored right after the object header and end with a
zero byte [22], and a `bytes` object is stored the same way. So the address of the data is
the address of the object plus its size, minus the length, minus one. Figure 4 shows the code. It's used for the
encoded master password, the decrypted bytes, the JSON text, every typed password, the vault's
copies of the fields and the clipboard buffers. A failed unlock wipes the typed master password
too.

```python
def _data_address(obj):
    # For bytes and compact ASCII str objects in CPython, the characters
    # are stored at the end of the object, followed by one NUL byte.
    return id(obj) + sys.getsizeof(obj) - len(obj) - 1


def wipe(obj):
    """Overwrite obj with zeros in place. Returns True if it was wiped."""
    if isinstance(obj, SecretBytes):
        obj.wipe()
        return True
    if isinstance(obj, bytearray):
        obj[:] = bytes(len(obj))
        return True
    if isinstance(obj, memoryview):
        if obj.readonly:
            return False
        obj[:] = bytes(obj.nbytes)
        return True
    if type(obj) not in (bytes, str) or not _CPYTHON or len(obj) < 2:
        return False
    if type(obj) is str and not obj.isascii():
        # Non-ASCII strings use a different layout, so they are left alone.
        return False
    ctypes.memset(_data_address(obj), 0, len(obj))
    return True
```

Figure 4. The `wipe()` function from `secmem.py`.

Writing into an immutable object is dangerous if anything else still uses it. Python shares the
empty string and one-character strings between all code, so `wipe()` never touches strings
shorter than 2 characters. Non-ASCII strings use a different layout and are skipped too. To make
sure wiping never changes a string that some other code still uses, the vault keeps its own copy
of every field, made with `private_copy()`, and only wipes those copies.

On Linux core dumps are turned off when the program starts, so a crash can't write the memory to
a file. What wiping can't reach is described in section 3.6.

## 2.7 Input validation and sanitization

The rules for the fields are in `validate.py`, and the vault path is checked in `storage.py`. The CLI uses them when it reads input. The vault uses them
again inside every record operation, so code that calls the vault directly can't skip them. The
vault also checks every record it reads after decrypting, in case an older version or a bug stored
something that isn't allowed. Where possible the rules are allow-lists, as OWASP recommends
[23]. Table 2 shows the rule for each field.

Table 2. Input rules for each field.

| Field | Rule |
|---|---|
| Entry name | `[A-Za-z0-9._@-]{1,64}`, so no spaces, path or shell characters |
| `--length` | ASCII digits only, a number from 8 to 128 |
| Username | At most 256 characters, normalised to NFC |
| Notes | At most 1024 characters, normalised to NFC |
| Password | 1 to 1024 characters, kept exactly as typed |
| Master password | 15 to 1024 characters, kept exactly as typed |
| Yes or no answer | At most 16 characters |
| Vault path | No control characters, resolved with `realpath`, must end in `.json` |
| Stored record | Exactly the five known fields, each checked with the rules above |

For usernames, notes and passwords an allow-list of characters would be too strict, because names
like "Jürgen" or "名前" are fine. So these fields refuse some Unicode categories instead: control
characters (Cc), invisible format characters (Cf), lone surrogates (Cs), private use characters
(Co), unassigned code points (Cn), and line and paragraph separators (Zl, Zp). Control characters
include the escape character, and an escape sequence like `ESC[2J` would clear or change the
screen when the field is printed. Format characters include U+202E, which reverses the direction
of the text, and U+200B, a zero-width space. Boucher and Anderson showed how such characters make
text look different from what it really is [24]. In a password manager that could be a
username that looks like someone else's.

Usernames and notes are normalised to NFC [25], so the same text always has the same code
points. For example "é" can be one character or "e" plus a combining accent. The length is counted
after normalising. Input more than four times the limit is refused before normalising, so a huge
input isn't processed at all. Passwords aren't normalised, because a stored password has to stay exactly as the website
expects it.

`--length` shows why one check isn't enough. Python's `int()` accepts `" 20"`, `"2_0"`, `"+20"`
and even Arabic-Indic digits. So the text is first checked with the regular expression
`[0-9]{1,3}`, and only then converted.

Command injection isn't possible because no input is ever passed to a shell. The only external
commands are the clipboard tools on Linux and macOS, and they are fixed argument lists without a
shell, with the password going in through standard input (CWE-78 [26]). Path traversal is
handled by resolving the vault path with `realpath` before it's checked, so `..` is gone by then.

## 2.8 Per-user access control

The vault is personal, so the user here is the operating system account. Every file pwm uses, that
is the vault, the lock file, the log and the `~/.pwmanager` folder, must belong to the current user,
and nobody else may have access to it.

On Linux the owner uid must be the effective uid of the process, and the group and other
permission bits must be 0, so files are 0600 and folders 0700. The check uses `fstat` on the
already open file, so it checks exactly the file that is being used. Checking the path first and
opening it later would leave a gap in which someone could swap the file, which is the race
condition from CWE-367 [27].

On Windows file modes don't mean anything, so `access.py` uses the Win32 security API through
`ctypes`. The owner SID of the file must be the SID of the current user, and the DACL may only
contain entries for that user. New files and folders get a protected DACL with a single entry:
full control for the current user. It's set with `SetNamedSecurityInfoW` [28] and the flag
`PROTECTED_DACL_SECURITY_INFORMATION`, which means the DACL can't inherit entries from the folder
[29]. This removes the entries every new file normally gets from its folder, like
Administrators and other users. After that, `icacls` shows only one entry on the vault: the
current user with full control.

A file that belongs to another user is refused with "belongs to another user". A file that's ours
but too open, for example a vault made by the Checkpoint 2 version, is fixed and the fix is
logged. I chose to fix it instead of refusing it: if someone could read the file before, refusing
now wouldn't undo that, but fixing it stops it from happening again.

Inside the program, every record operation starts with `_authorize()`. These are checking if a
name exists, listing, reading, adding, updating, deleting, saving and changing the master
password. It refuses if the vault is already locked, or if the process
is no longer running as the user who unlocked it. The tests call all eight operations in both
situations.

## 2.9 Error handling and logging

Only the errors the program raises on purpose, `PwmError` and its subclasses, show their message
to the user. Any other exception prints "error: unexpected error", and the log gets only the
class name of the exception, never its message, because a message from a library could contain
paths or other internal details. No traceback is ever shown. Error messages with internal details
are the weakness CWE-209 [30], and OWASP also recommends generic messages for the user and
details only in a protected log [31]. The exit code is 0 for success, 1 for an error, 2 for
bad arguments and 130 when the user presses Ctrl+C.

Security events are written to `pwm.log` next to the vault, one JSON object per line. Every line has the
time, the level, the event, the outcome, the command, the user (the uid on Linux, the SID on
Windows) and the process ID. These are the "when, where, who and what" that OWASP lists for
security logs [32]. pwm has no network side, so the user and the process ID take the place
of a source address. The logged events are: vault created, unlocked or failed to unlock, saved,
entry added, read, listed, updated, deleted and copied, password generated, master password
changed, access denied, permissions fixed, input rejected, command cancelled and errors.
Figure 5 shows four records from the log of a test run. In the file each record is one line. Here
they're wrapped to fit the page, and the Windows SID is shortened.

```
{"ts": "2026-12-05T22:22:31.712Z", "level": "INFO",
 "event": "vault.unlock", "outcome": "ok", "command": "list",
 "user": "S-1-5-21-...-1001", "pid": 9600}
{"ts": "2026-12-05T22:22:31.712Z", "level": "INFO",
 "event": "entry.list", "outcome": "ok", "count": 2, "command": "list",
 "user": "S-1-5-21-...-1001", "pid": 9600}
{"ts": "2026-12-05T22:22:34.178Z", "level": "WARNING",
 "event": "vault.unlock", "outcome": "fail",
 "reason": "bad_password_or_changed_file", "command": "list",
 "user": "S-1-5-21-...-1001", "pid": 32808}
{"ts": "2026-12-05T22:22:38.385Z", "level": "WARNING",
 "event": "error", "outcome": "fail", "reason": "UserError",
 "command": "add", "user": "S-1-5-21-...-1001", "pid": 13768}
```

Figure 5. Records from `pwm.log`.

The log is built so that a secret can't get into it. Event names must come from a fixed list, and
the only extra fields are `reason`, `file` and `count`. Every value must match a strict pattern,
for example a reason is at most 40 letters, digits or underscores. Anything else is written as
"invalid". There's no field for free text, so passwords, usernames, notes and error messages can't
be logged, which is the weakness from CWE-532 [33]. Entry names aren't logged either, because
the vault keeps them encrypted. Every line is written with `json.dumps` and `ensure_ascii`, so a
value with a newline can't start a fake log line, the log injection from CWE-117 [34].

The log file gets the same owner and permission checks as the vault. When it reaches 1 MiB it's
moved to `pwm.log.1`. If writing the log fails, the command still works and nothing extra is
printed.

## 2.10 User interface

pwm has these commands:

- `pwm init` creates a vault
- `pwm add <name>` adds an entry, with `--generate` for a random password
- `pwm get <name>` shows an entry, and `--copy` copies its password
- `pwm list` lists the names and usernames
- `pwm update <name>` changes an entry
- `pwm delete <name>` deletes an entry after asking
- `pwm generate` makes a random password and copies it
- `pwm change-master` changes the master password

`--vault PATH` uses another vault file, and `--length N` sets the length of a generated password.
Figure 6 shows a normal session. Nothing is shown while a password is typed, so the password
prompts stay empty. The full description of every command is in the user manual.

```
PS> pwm add github
Master password:
Username: javid
Password:
Repeat password:
Notes (optional): school account
Added 'github'.

PS> pwm list
Master password:
email   student@example.com
github  javid
2 entries

PS> pwm get github
Master password:
name:      github
username:  javid
password:  ******** (hidden, use --copy)
notes:     school account
created:   2026-12-05T22:22:28Z
modified:  2026-12-05T22:22:28Z
```

Figure 6. A normal session in PowerShell.

The program never prints a password. `get` shows it as `********`, and the only way to get it out
is `get --copy`, which puts it on the clipboard. `generate` and `add --generate` don't show the new
password either. The clipboard is cleared after 20 seconds, or right away with Ctrl+C, but only if
it still holds the copied password. If the user copied something else in the meantime, it's left
alone. On Windows the program also adds the clipboard formats `CanIncludeInClipboardHistory` and
`CanUploadToCloudClipboard` with the value 0 and `ExcludeClipboardContentFromMonitorProcessing`,
which ask Windows and clipboard tools not to keep the password in the clipboard history or send it
to the cloud clipboard [35]. On Linux and macOS the password goes to `wl-copy`, `xclip`,
`xsel` or `pbcopy` through standard input, never on the command line.

Generated passwords are made with the `secrets` module, which is meant for security, unlike the
`random` module [36]. They always have lowercase and uppercase letters, digits and symbols.
`delete` asks before it deletes anything, and `init` refuses to overwrite an existing vault.

# 3 Security analysis

This chapter describes the threat model, the vulnerabilities and how they are mitigated, how the
program was tested and what the tests found, and the risks that remain.

## 3.1 Threat model

The threat model follows the steps from the Week 2 lecture, which come from Meier et al. [37]:
identify the assets, create an architecture overview, decompose the application, identify the
threats, document them and rate them. The architecture is in section 2.2 and the full threat
model is in `docs/design.md`.

The assets are the master password, the stored credentials (usernames, passwords and notes), the
key derived from the master password, and the vault file itself, which has to stay intact. The
attackers I considered are:

- someone who gets a copy of `vault.json`, for example from a stolen laptop, a backup or a cloud
  folder
- another user on the same computer
- someone looking at the screen
- the user making mistakes, like typing something wrong or the program crashing while it saves

Each threat is rated High, Medium or Low, from how likely it is and how bad the result would be.
Table 3 shows the six groups of threats.

Table 3. Threat groups and their ratings.

| Group | IDs | High | Medium | Low |
|---|---|---|---|---|
| Master password | M1 to M6 | 1 | 2 | 3 |
| Vault at rest | V1 to V8 | 3 | 4 | 1 |
| Vault in memory | R1 to R3 | 0 | 2 | 1 |
| Interface | I1 to I6 | 1 | 3 | 2 |
| Access control | A1 to A4 | 0 | 2 | 2 |
| Logging and errors | L1 to L4 | 1 | 1 | 2 |
| Total | 31 threats | 6 | 14 | 11 |

The High threats are offline guessing of the master password (M1), reading the vault file (V1),
changing it (V2), nonce reuse (V4), predictable generated passwords (I5) and secrets in the log
(L1). The first four groups were in the Checkpoint 1 design. The access control and logging
groups and M6 were added at Checkpoint 3, when those parts were built.

## 3.2 Vulnerabilities and mitigations

Table 4 lists the most important threats, how pwm mitigates them and which test cases check the
mitigation. The test case IDs are the ones in Appendix 1.

Table 4. The main threats, their mitigations and the test cases for them.

| ID | Threat | Rating | Mitigation | Tests |
|---|---|---|---|---|
| M1 | Offline guessing of the master password | High | Argon2id with 64 MiB, a random salt, at least 15 characters | T02, T07 |
| V1 | Reading the vault file | High | AES-256-GCM, entry names encrypted too | T03, T45 |
| V2 | Changing the ciphertext or the header | High | GCM tag, header as associated data, strict header checks | T04 to T06, T09, T10, T13 to T15 |
| V3 | Lowering the KDF settings in the header | Medium | Minimum and maximum for every setting | T07, T08 |
| V4 | Nonce reuse | High | New random nonce on every save | T11 |
| V6 | Crash while saving | Medium | Temporary file, `fsync`, `os.replace` | T19 |
| V7 | Symlink attack | Medium | `lstat`, `O_NOFOLLOW`, `O_EXCL` | T20 |
| I1 | Bad or harmful input | Medium | `validate.py` in the CLI, the vault and on stored records | T24 to T31 |
| I2 | Path traversal | Medium | `realpath` before the check, must end in `.json` | T21, T22 |
| I4 | Password left on the clipboard | Medium | Cleared after 20 s if unchanged, no history | T52 |
| I5 | Predictable generated passwords | High | `secrets` module | T53 |
| R1 | Secrets left in memory | Medium | `SecretBytes`, `wipe()`, own copies wiped on lock | T32 to T38 |
| A1, A2 | Other users using or reading our files | Medium | Owner check and private permissions on every file | T39, T42, T43 |
| A3 | Record operation on a locked vault or by another user | Low | `_authorize()` in every record operation | T40, T41 |
| A4 | Two commands changing the vault at once | Low | Vault lock file | T44 |
| L1 | A secret in the log | High | Fixed events and fields, every value checked | T45 to T47 |
| L2 | Internal details in an error | Medium | Generic messages, only the class name logged | T48 |

Some mitigations work in layers. For example, a changed header is stopped three times: by the
strict checks, by the minimum and maximum for the KDF settings, and by the GCM tag. Input is
checked in the CLI, again in the vault and again when the vault is read. If one layer has a bug,
the next one still stops the attack. Storing all entries encrypted also avoids CWE-312, cleartext
storage of sensitive information [38].

## 3.3 Testing

There are 243 automated tests written with pytest. Table 5 shows what each test file covers.

Table 5. The automated tests.

| File | Tests | What they cover |
|---|---|---|
| `test_validate.py` | 108 | Every input rule: limits and one over, escape sequences, invisible characters, odd numbers, NFC, bad stored records |
| `test_cli.py` | 33 | Every command, wrong password, passwords never printed, clipboard, bad arguments, no traceback |
| `test_access.py` | 27 | Private files, fixing open permissions, another user's file, symlinks, record operations when locked or for another user, the vault lock |
| `test_crypto.py` | 18 | Round trip, wrong password, changed ciphertext and header, weak or huge KDF settings, nonce reuse |
| `test_secmem.py` | 18 | Wiping bytes and strings, the key buffer, plaintext wiped after encrypting and decrypting, every typed secret wiped |
| `test_storage.py` | 14 | Atomic save, no temporary files left, permissions, bad paths, traversal, symlinks, size limit |
| `test_audit.py` | 12 | JSON lines, security events logged, no secrets in any file, log injection, a broken log |
| `test_vault.py` | 9 | Create, unlock, change the master password, no hash or plaintext on disk |
| `test_fuzz.py` | 4 | About 900 randomly changed vault files, headers and payloads, and deeply nested JSON |

The tests never touch a real vault. Every test gets its own temporary folder, and the CLI tests
use fakes for `getpass`, `input` and the clipboard. The fakes also remember every secret they hand
to the program, so the memory tests can check afterwards that each of these objects was
overwritten with zeros. All tests use the real Argon2id settings, except the fuzz tests, which
test the parsing and use a fast fake KDF.

From the tests I wrote 54 security test cases, T01 to T54, in seven groups: master password and
encryption, the vault file, input validation, secrets in memory, access control, logging and
errors, and the interface. Each case says what was tried, what should happen and which tests
check it. All of them are in Appendix 1. Table 6 shows some of the attacks and what happened.

Table 6. Examples of attacks from the security test cases.

| Case | Attack | Result |
|---|---|---|
| T04 | Flip one bit of the ciphertext | Refused, "could not unlock vault" |
| T05 | Replace the salt in the header with zeros | Refused |
| T07 | Lower `time_cost` to 1 or `memory_cost` to 8 KiB | Refused before Argon2id runs |
| T08 | Set `memory_cost` to 2<sup>31</sup> KiB | Refused before Argon2id runs |
| T16 | 200 000 nested brackets in the file | "could not unlock vault", no crash |
| T20 | Replace `vault.json` with a symlink | Refused, the target is unchanged |
| T24 | Entry names `../x`, `$(id)`, `` `id` ``, `a;b` | Refused |
| T25 | Username with the escape sequence `ESC[31m` | Refused |
| T26 | Username with U+202E or a zero-width space | Refused |
| T27 | `--length` as `" 20"`, `2_0`, `1e3` or Arabic-Indic digits | Refused |
| T46 | A value with a newline and a fake JSON event | Still one log line, value logged as "invalid" |
| T48 | An exception with a secret in its message | "unexpected error", only the class name logged |

The full test suite was run on 6 December 2026. On Windows 11 with Python 3.13.7, 239 tests passed
and 4 were skipped: two symlink tests, because creating symlinks on Windows needs administrator
rights or developer mode, and two file mode tests, because modes like 0600 only exist on Linux
and macOS. On Windows the same protection is tested through the ACL tests. On Ubuntu 24.04 in WSL
2 with Python 3.12.3, 242 tests passed and 1 was skipped: the check that the key buffer is locked
in RAM only runs on Windows, because `mlock` can fail on Linux when `RLIMIT_MEMLOCK` is low. The
complete output is in `docs/test-results/`.

The automated CLI tests use a fake `getpass`, so they can't show that the real prompts hide what's
typed. For that, `tools/console_check.py` runs the real program in a Windows pseudo console
(ConPTY), where `getpass` reads from a real console just like when a person types. It goes through
18 steps in a new temporary folder: it creates a vault, adds entries, tries a wrong password, bad
names and a bad path, changes one character of the ciphertext, lowers the KDF settings in the
header, changes the master password, checks the ACL with `icacls` and searches every file for the
secrets it typed. All 18 steps passed. Figure 7 shows some of the attacks from that run. On Linux
I did a similar check in a pseudo terminal: the prompts didn't show the passwords, the folder was
0700, the vault, lock and log files were 0600, and none of the secrets were in any file.

```
PS> pwm list                      (wrong master password)
Master password:
error: could not unlock vault     (3.0 s in all, with the 2 s delay)

PS> pwm list                      (one character of the ciphertext changed)
Master password:
error: could not unlock vault

PS> pwm list                      (memory_cost set to 1024 in the header)
Master password:
error: could not unlock vault

PS> pwm add "my bank!"
usage: pwm add [-h] [--generate] [--length LENGTH] name
pwm add: error: argument name: entry name must be 1-64 characters: letters, digits, . _ @ -

PS> pwm --vault ..\..\secret.txt list
error: vault path must end in .json
```

Figure 7. Attacks on the real program in a Windows console.

## 3.4 Static and dynamic analysis

For static analysis I used Bandit [4], which looks for common security problems in Python
code. `bandit -r src` reports no issues. Without the `# nosec` comments it finds 7 low severity
issues, which I checked one by one. Table 7 shows them. Each one has a `# nosec` comment with the reason in the code, and the
output of both runs, with and without these comments, is in `docs/test-results/bandit.txt`.

Table 7. Bandit findings and why they are not a problem.

| Finding | Where | Why it's fine |
|---|---|---|
| B404, import of `subprocess` | `clipboard.py` | Only used for the clipboard tools on Linux and macOS |
| B603, `subprocess` call (2 times) | `clipboard.py` | Always one of the fixed command lists, no shell, the password goes through standard input |
| B105, hard-coded password | `validate.py` | It's the length limit `"password": 1024`, not a password |
| B110, `try`, `except`, `pass` (3 times) | `audit.py`, `secmem.py`, `vault.py` | A broken log must not stop a command, and `__del__` must never raise |

For dynamic analysis, `test_fuzz.py` is a simple fuzzer. It takes a valid vault and changes it at
random with a fixed seed, so a failure can be repeated: 400 changes to the raw file (flipped bits,
removed and inserted bytes, cut and doubled files), 300 changes to the header (wrong types, huge
numbers, missing and extra keys), 200 payloads that are correctly encrypted but have the wrong
structure, and a file with 200 000 levels of nested brackets. The only allowed results are that
the vault opens or that one of the program's own errors comes out. Any other exception, like
`KeyError`, `TypeError` or `RecursionError`, would end as "unexpected error" and is a bug.

The fuzzer found one. Deeply nested JSON made `json.loads` raise `RecursionError`, which isn't a
JSON error, so it wasn't caught where the other file errors are. `storage.py` now catches it and
says "could not unlock vault" like for any other broken file.

## 3.5 Problems found and fixed

The tests and the reviews during the project found these problems, which are fixed now:

- Deeply nested JSON caused a `RecursionError` (found by the fuzzer, section 3.4).
- `int()` alone let input like `" 20"` and `"2_0"` through as `--length`. The text is now checked
  with a regular expression first.
- On Windows, vaults made by the Checkpoint 2 version kept the ACL every new file gets from its
  folder, so other users of the computer could read them. `access.py` now makes every file private
  and fixes old vaults.
- At Checkpoint 2 the strings with passwords couldn't be wiped. `secmem.wipe()` now overwrites them
  in place, and the vault keeps its own copies so wiping can't break other code.
- The first design had a `get --show` option that printed the password. The instructions say the
  interface must never show passwords in cleartext, so it was removed at Checkpoint 2.
- The KDF settings in the header only had a minimum at first. Without a maximum, a changed header
  could make the program use huge amounts of memory, so a maximum was added.
- The master password minimum was 12 characters until the final version. It's now 15, following
  NIST SP 800-63B-4.

## 3.6 Remaining risks

Some risks are still there. Some can't be solved by a program like this, and some I accepted.

- Python makes copies of strings that I can't reach. Non-ASCII strings can't be wiped, the JSON
  encoder and the libraries make short-lived copies, and the `cryptography` library and OpenSSL
  keep their own copies of the key while they use it. Each command only runs for a few seconds,
  which limits this.
- Someone who can write to the folder can put an older copy of the vault back (V8). They still
  need the master password to read it, so they only gain old data.
- Malware running as the same user can read the process memory, the clipboard and the keyboard.
  This was out of scope from the start.
- An administrator on Windows can take ownership of any file, and root can read anything on Linux.
  The private ACL and the 0600 mode don't stop them.
- The 2 second delay only slows down someone typing at the prompt. A copied vault file is attacked
  offline, where only Argon2id and the length of the master password help.
- The program asks Windows not to keep the password in the clipboard history, but a third-party
  clipboard manager may ignore that.
- I couldn't test on macOS. The macOS clipboard code (`pbcopy`) and the POSIX file checks should
  work there, but they weren't run.

# 4 Conclusion

The goal of the project was a password manager that uses the secure programming topics of the
course in a real program. pwm does what was planned at Checkpoint 1, and every requirement from the
project instructions is in. Table 8 shows where each requirement is handled and how it was tested.

Table 8. The project requirements and where pwm meets them.

| Requirement | Where in pwm | How it was checked |
|---|---|---|
| Secure storage of credentials, add, retrieve, update and delete | AES-256-GCM in `crypto.py`, commands in `cli.py` and `vault.py` | T03 to T13, console check |
| Master password, never stored in plaintext | Argon2id, no stored hash, the GCM tag is the check | T01 to T03, T12 |
| Secure memory management | `secmem.py`, `SecretBytes`, `wipe()` | T32 to T38 |
| Input validation and sanitization | `validate.py`, used in three places | T24 to T31, 108 tests |
| Interface that never shows passwords | `get` hides them, the clipboard is cleared | T51 to T54, console check |
| Per-user access control on every record operation | `access.py`, `_authorize()` | T39 to T44 |
| Secure errors and structured logging without secrets | `cli.py`, `audit.py` | T45 to T50 |
| User manual | `docs/user-manual.md` | |
| Report | This report | |
| Test cases and results | `docs/testing.md`, `docs/test-results/`, Appendix 1 | 243 tests, none fail |

The two parts that took the most work were memory handling and access control on Windows. Python
protects against buffer overflows, but it makes it hard to remove a secret from memory, because
strings can't be changed and copies are made everywhere. Writing into the objects with `ctypes`
works, but only with care, and the vault had to keep its own copies so that wiping never breaks
other code. On Windows `chmod 600` does nothing, so the permissions had to be read and written as
ACLs through the Win32 API, which was harder than I expected.

The code that encrypts the vault is short. Most of the protection in that part comes from the
decisions around it: using the header as associated data, refusing weak and huge KDF settings, and
making a new nonce on every save. The tests also found real bugs, for example the `RecursionError`
from deeply nested JSON. The 12-character minimum I chose at the start was below what NIST SP
800-63B-4 asks for, and I only changed it to 15 after reading the guideline for the final version.

If I continued the project, I would first work on rollback. A save counter kept in the vault and
also outside the vault folder would show when an older copy was put back, unless the attacker
can change both. I would also move the decrypted entries into locked memory, run a
coverage-guided fuzzer on the vault reader, and test on macOS.

# References

[1] A. Ghasempour, "ICS0022 Secure Programming: Project instructions. Semester project: requirements, checkpoints and assessment," Tallinn University of Technology, Tallinn, Estonia, 2026.

[2] Python Cryptographic Authority, "Authenticated encryption," *cryptography* documentation. Accessed: Dec. 6, 2026. [Online]. Available: <https://cryptography.io/en/latest/hazmat/primitives/aead/>

[3] H. Schlawack, "API reference," *argon2-cffi 25.1.0* documentation. Accessed: Dec. 6, 2026. [Online]. Available: <https://argon2-cffi.readthedocs.io/en/stable/api.html>

[4] PyCQA, "Bandit documentation." Accessed: Dec. 6, 2026. [Online]. Available: <https://bandit.readthedocs.io/en/latest/>

[5] E. A. Margffoy Tuay, "pywinpty: Pseudoterminals for Windows in Python," GitHub repository. Accessed: Dec. 6, 2026. [Online]. Available: <https://github.com/andfoy/pywinpty>

[6] Anthropic, "Claude Opus 5.5" [Large language model], used through Claude Code, 2026. Accessed: Dec. 6, 2026. [Online]. Available: <https://code.claude.com/docs/en/overview>

[7] A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, "Argon2 memory-hard function for password hashing and proof-of-work applications," RFC 9106, Sep. 2021. Accessed: Dec. 6, 2026. [Online]. Available: <https://www.rfc-editor.org/rfc/rfc9106.html>

[8] OWASP Foundation, "Password storage cheat sheet," *OWASP Cheat Sheet Series*. Accessed: Dec. 6, 2026. [Online]. Available: <https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html>

[9] National Institute of Standards and Technology, "Advanced Encryption Standard (AES)," Federal Information Processing Standards Publication 197, updated May 2023, doi: [10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1).

[10] M. Dworkin, "Recommendation for block cipher modes of operation: Galois/Counter Mode (GCM) and GMAC," NIST Special Publication 800-38D, Nov. 2007, doi: [10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D).

[11] H. Böck, A. Zauner, S. Devlin, J. Somorovsky, and P. Jovanovic, "Nonce-disrespecting adversaries: Practical forgery attacks on GCM in TLS," in *Proc. 10th USENIX Workshop on Offensive Technologies (WOOT 16)*, Austin, TX, USA, Aug. 2016. Accessed: Dec. 6, 2026. [Online]. Available: <https://www.usenix.org/conference/woot16/workshop-program/presentation/bock>

[12] The MITRE Corporation, "CWE-204: Observable response discrepancy," *Common Weakness Enumeration*, ver. 5.0. Accessed: Dec. 6, 2026. [Online]. Available: <https://cwe.mitre.org/data/definitions/204.html>

[13] D. Temoshok et al., "Digital identity guidelines: Authentication and authenticator management," NIST Special Publication 800-63B-4, Jul. 2025, doi: [10.6028/NIST.SP.800-63B-4](https://doi.org/10.6028/NIST.SP.800-63B-4).

[14] Python Software Foundation, "getpass: Portable password input," *The Python Standard Library*, Python 3 documentation. Accessed: Dec. 6, 2026. [Online]. Available: <https://docs.python.org/3/library/getpass.html>

[15] Python Software Foundation, "tempfile: Generate temporary files and directories," *The Python Standard Library*, Python 3 documentation. Accessed: Dec. 6, 2026. [Online]. Available: <https://docs.python.org/3/library/tempfile.html>

[16] Python Software Foundation, "os: Miscellaneous operating system interfaces," *The Python Standard Library*, Python 3 documentation. Accessed: Dec. 6, 2026. [Online]. Available: <https://docs.python.org/3/library/os.html>

[17] The Linux man-pages project, "open(2)," Linux manual page. Accessed: Dec. 6, 2026. [Online]. Available: <https://man7.org/linux/man-pages/man2/open.2.html>

[18] The MITRE Corporation, "CWE-59: Improper link resolution before file access ('link following')," *Common Weakness Enumeration*, ver. 5.0. Accessed: Dec. 6, 2026. [Online]. Available: <https://cwe.mitre.org/data/definitions/59.html>

[19] The MITRE Corporation, "CWE-226: Sensitive information in resource not removed before reuse," *Common Weakness Enumeration*, ver. 5.0. Accessed: Dec. 6, 2026. [Online]. Available: <https://cwe.mitre.org/data/definitions/226.html>

[20] Microsoft, "VirtualLock function (memoryapi.h)," *Microsoft Learn*, Win32 API documentation. Accessed: Dec. 6, 2026. [Online]. Available: <https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtuallock>

[21] The Linux man-pages project, "mlock(2)," Linux manual page. Accessed: Dec. 6, 2026. [Online]. Available: <https://man7.org/linux/man-pages/man2/mlock.2.html>

[22] M. von Löwis, "PEP 393: Flexible string representation," *Python Enhancement Proposals*, Jan. 2010. Accessed: Dec. 6, 2026. [Online]. Available: <https://peps.python.org/pep-0393/>

[23] OWASP Foundation, "Input validation cheat sheet," *OWASP Cheat Sheet Series*. Accessed: Dec. 6, 2026. [Online]. Available: <https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html>

[24] N. Boucher and R. Anderson, "Trojan Source: Invisible vulnerabilities," in *Proc. 32nd USENIX Security Symposium*, Anaheim, CA, USA, Aug. 2023, pp. 6507-6524. Accessed: Dec. 6, 2026. [Online]. Available: <https://www.usenix.org/conference/usenixsecurity23/presentation/boucher>

[25] K. Whistler, "Unicode normalization forms," Unicode Standard Annex #15, rev. 58, Unicode Consortium, Aug. 2026. Accessed: Dec. 6, 2026. [Online]. Available: <https://www.unicode.org/reports/tr15/>

[26] The MITRE Corporation, "CWE-78: Improper neutralization of special elements used in an OS command ('OS command injection')," *Common Weakness Enumeration*, ver. 5.0. Accessed: Dec. 6, 2026. [Online]. Available: <https://cwe.mitre.org/data/definitions/78.html>

[27] The MITRE Corporation, "CWE-367: Time-of-check time-of-use (TOCTOU) race condition," *Common Weakness Enumeration*, ver. 5.0. Accessed: Dec. 6, 2026. [Online]. Available: <https://cwe.mitre.org/data/definitions/367.html>

[28] Microsoft, "SetNamedSecurityInfoW function (aclapi.h)," *Microsoft Learn*, Win32 API documentation. Accessed: Dec. 6, 2026. [Online]. Available: <https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setnamedsecurityinfow>

[29] Microsoft, "SECURITY_INFORMATION," *Microsoft Learn*, Win32 API documentation. Accessed: Dec. 6, 2026. [Online]. Available: <https://learn.microsoft.com/en-us/windows/win32/secauthz/security-information>

[30] The MITRE Corporation, "CWE-209: Generation of error message containing sensitive information," *Common Weakness Enumeration*, ver. 5.0. Accessed: Dec. 6, 2026. [Online]. Available: <https://cwe.mitre.org/data/definitions/209.html>

[31] OWASP Foundation, "Error handling cheat sheet," *OWASP Cheat Sheet Series*. Accessed: Dec. 6, 2026. [Online]. Available: <https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html>

[32] OWASP Foundation, "Logging cheat sheet," *OWASP Cheat Sheet Series*. Accessed: Dec. 6, 2026. [Online]. Available: <https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html>

[33] The MITRE Corporation, "CWE-532: Insertion of sensitive information into log file," *Common Weakness Enumeration*, ver. 5.0. Accessed: Dec. 6, 2026. [Online]. Available: <https://cwe.mitre.org/data/definitions/532.html>

[34] The MITRE Corporation, "CWE-117: Improper output neutralization for logs," *Common Weakness Enumeration*, ver. 5.0. Accessed: Dec. 6, 2026. [Online]. Available: <https://cwe.mitre.org/data/definitions/117.html>

[35] Microsoft, "Clipboard formats," *Microsoft Learn*, Win32 API documentation. Accessed: Dec. 6, 2026. [Online]. Available: <https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats>

[36] Python Software Foundation, "secrets: Generate secure random numbers for managing secrets," *The Python Standard Library*, Python 3 documentation. Accessed: Dec. 6, 2026. [Online]. Available: <https://docs.python.org/3/library/secrets.html>

[37] J. D. Meier, A. Mackman, M. Dunner, S. Vasireddy, R. Escamilla, and A. Murukan, "Threat modeling," ch. 3 in *Improving Web Application Security: Threats and Countermeasures*. Microsoft patterns & practices, Jun. 2003. Accessed: Dec. 6, 2026. [Online]. Available: <https://learn.microsoft.com/en-us/previous-versions/msp-n-p/ff648644(v=pandp.10)>

[38] The MITRE Corporation, "CWE-312: Cleartext storage of sensitive information," *Common Weakness Enumeration*, ver. 5.0. Accessed: Dec. 6, 2026. [Online]. Available: <https://cwe.mitre.org/data/definitions/312.html>

# Appendix 1 – Security test cases

Table 9 lists all 54 security test cases. The threat IDs in brackets are the ones from the threat
model in `docs/design.md`. "Pass" means the automated tests for the case passed on Windows and on
Linux, unless the case says it only runs on one of them. The test names for each case are in
`docs/testing.md`.

Table 9. Security test cases and their results.

| ID | Attack or case | Input | Expected | Result |
|---|---|---|---|---|
| T01 | Wrong master password (M5, M6) | `pwm list` with a wrong password | `could not unlock vault`, exit 1, a WARNING line in the log | Pass |
| T02 | Weak master password (M1) | `pwm init` with `short` | Refused: at least 15 characters | Pass |
| T03 | Master password or a hash of it stored on disk (M1) | Create a vault, search the file | Neither is in the file | Pass |
| T04 | Ciphertext changed (V2) | One bit flipped | Refused | Pass |
| T05 | Header changed (V2) | Salt replaced with zeros | Refused | Pass |
| T06 | KDF setting changed inside the allowed range (V2) | `time_cost` 3 to 4 | The GCM tag check fails | Pass |
| T07 | KDF settings lowered to make guessing cheaper (V3) | `time_cost` 1, `memory_cost` 8, `parallelism` 1 | Refused before Argon2id runs | Pass |
| T08 | KDF settings raised to use all memory (V3) | `memory_cost` 2^31 KiB | Refused before Argon2id runs | Pass |
| T09 | Unknown format or algorithm in the header | `pbkdf2`, `aes-128-cbc`, version 2, bad base64, short salt | Refused | Pass |
| T10 | Extra or missing header keys | `extra` key, no `nonce`, no header, `None`, `[]` | Refused | Pass |
| T11 | Nonce reuse (V4) | Save the same data twice with the same key | Different nonce and ciphertext | Pass |
| T12 | Old master password after a change | `change-master`, then the old password | Old one refused, new salt, new one works | Pass |
| T13 | Correctly encrypted but wrong contents | Payload with the wrong structure, encrypted with the right key | Refused | Pass |
| T14 | Damaged vault file | 400 random changes: flipped bits, cut and inserted bytes, truncated and doubled files | Only our own errors, never a crash or traceback | Pass |
| T15 | Header values with the wrong type | 300 random changes (`None`, `True`, `-1`, `2**64`, lists, missing keys) | Only our own errors | Pass |
| T16 | Deeply nested JSON | 200 000 `[` and `]` | `could not unlock vault`, no `RecursionError` | Pass |
| T17 | File that isn't JSON | Bytes `ff fe` and text | `could not unlock vault` | Pass |
| T18 | Huge file | File over the size limit | Refused before it's read into memory | Pass |
| T19 | Crash while saving (V6) | A save that fails half way | Old vault unchanged, no temp file left | Pass |
| T20 | Symlink attack (V7) | `vault.json` is a link to another file | Refused, the other file is unchanged | Pass on Linux, skipped on Windows (no symlink rights) |
| T21 | Path traversal (I2) | `a/../vault.json`, `vault.txt`, `..\..\secret.txt` | `..` is resolved before the check, paths not ending in `.json` refused | Pass |
| T22 | Bad characters in the vault path | NUL, ESC, U+202E, newline, 5000 characters | Refused | Pass |
| T23 | Overwriting a vault (I6) | `pwm init` when a vault exists | Refused | Pass |
| T24 | Path and shell characters in entry names (I1) | `../x`, `a/b`, `a\b`, `$(id)`, `` `id` ``, `a\|b`, `a;b`, NUL, newline, `é`, 65 characters | Refused | Pass |
| T25 | Terminal escape sequences | Username `red\x1b[31m`, `user\x1b[2J` | Refused | Pass |
| T26 | Look-alike text | U+202E right-to-left override, U+200B zero-width space, U+FEFF | Refused | Pass |
| T27 | Odd number formats for `--length` | `" 20"`, `2_0`, `+20`, `1e3`, `0x10`, `20.0`, Arabic-Indic digits, 7, 129 | Refused | Pass |
| T28 | Too long input | 257-character username, 1025-character notes, 2000 characters | Refused, the 2000 characters before normalising | Pass |
| T29 | Same text written two ways | `e` + combining accent | Stored as NFC, length counted after normalising | Pass |
| T30 | Bad records inside a decrypted vault | Wrong types, ESC in a username, bad timestamps, extra fields, `../x` as a name | Vault refused | Pass |
| T31 | Skipping the CLI | Calling `Vault.add` and `Vault.update` directly with bad input | Still refused | Pass |
| T32 | Key left in memory (R1) | Lock the vault | Key buffer is all zeros | Pass |
| T33 | Entries left in memory (R1) | Lock the vault | Name, username, password and notes strings are all zeros | Pass |
| T34 | Typed secrets left in memory | `add` and `change-master` | All 6 typed secrets are zeros afterwards | Pass |
| T35 | Master password after a failed unlock | Wrong password | Wiped | Pass |
| T36 | Copies made by the crypto code | Derive a key, encrypt, decrypt | Encoded password, JSON text and plaintext bytes are zeros | Pass |
| T37 | Key written to the page file (R1) | New key buffer | Locked in RAM with `VirtualLock` | Pass on Windows, skipped on Linux (memory lock limit) |
| T38 | Key shown or saved by accident | `repr()`, `str()`, `pickle` | Hidden, pickling refused | Pass |
| T39 | Vault owned by another user (A1) | Owner changed (faked in the test) | `belongs to another user`, exit 1 | Pass |
| T40 | Record operation on a locked vault (A3) | All 8 operations after `lock()` | Refused: the vault is locked | Pass |
| T41 | Record operation by a different OS user (A3) | All 8 operations with another current user | Refused | Pass |
| T42 | Other users reading our files (A2) | Vault, lock file and log after `add` | Owner only (0600, or an ACL with one entry) | Pass |
| T43 | Old vault with open permissions (A2) | A vault written the Checkpoint 2 way | Permissions fixed and logged | Pass |
| T44 | Two commands at the same time (A4) | Second unlock while the first is open | Refused: being used by another pwm command | Pass |
| T45 | Secrets in the log (L1) | Every command once, then search the log and every other file in the folder | None of the 8 secrets in the log, none of 6 in the other files | Pass |
| T46 | Log injection (L3) | `x"}\n{"event":"vault.unlock","outcome":"ok` as a value | Still one line, value written as `invalid` | Pass |
| T47 | Logging something new by mistake | Unknown event, unknown field `name="github"` | `ValueError` (a bug the tests catch) | Pass |
| T48 | Internal details in an error (L2) | An exception with a secret in its message | `error: unexpected error`, no traceback, only the class name in the log | Pass |
| T49 | Broken log file | A folder where the log file should be | The command works and prints nothing extra | Pass |
| T50 | Missing events | Every command | 13 expected event and outcome pairs in the log | Pass |
| T51 | Password shown on screen (I3) | `add`, `get`, `add --generate`, `generate` | The password never appears in the output | Pass |
| T52 | Password left on the clipboard (I4) | `get --copy` | Cleared after the timeout, but not if the user copied something else | Pass |
| T53 | Predictable or weak generated passwords (I5) | `generate_password(8)` 50 times | Right length and all 4 character classes (the code uses `secrets`, not `random`) | Pass |
| T54 | Deleting by mistake (I6) | `delete`, answer `n` | Nothing deleted | Pass |
