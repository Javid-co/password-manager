# pwm user manual

Javid Malikzade, ICS0022 Secure Programming, TalTech, 2026

`pwm` is a password manager that runs in the terminal. It keeps your logins (name, username,
password, notes) in one encrypted file called the vault. You open the vault with a master
password. `pwm` never shows a password on the screen. When you need one, it puts it on the
clipboard and removes it again after 20 seconds.

This manual is for people who use the program. How it works inside is in
[design.md](design.md) and in the report.

## 1. Installing

You need Python 3.10 or newer and git. Check with `python --version` (or `python3 --version`
on Linux and macOS).

Windows (PowerShell):

```
git clone https://github.com/Javid-co/password-manager.git
cd password-manager
python -m venv .venv
Set-ExecutionPolicy -Scope Process RemoteSigned -Force
.venv\Scripts\activate
pip install .
```

The `Set-ExecutionPolicy` line only changes the setting for the PowerShell window you have open.
Without it, Windows refuses to run the `activate` script.

Linux / macOS:

```
git clone https://github.com/Javid-co/password-manager.git
cd password-manager
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

On Debian and Ubuntu you may need `sudo apt install python3-venv` first. On Linux the clipboard
needs one of these tools: `wl-clipboard` (Wayland), `xclip` or `xsel`. Without them everything
works except copying to the clipboard.

After installing, the `pwm` command is available while the virtual environment is active.
Every time you open a new terminal, run the `activate` line again (on Windows also the
`Set-ExecutionPolicy` line). `python -m pwmanager` does the same as `pwm`.

## 2. Creating a vault

```
pwm init
```

```
Choose a master password (at least 15 characters). It cannot be recovered.
Master password:
Repeat master password:
Created a new vault at C:\Users\<you>\.pwmanager\vault.json
```

Nothing is shown while you type a password. That's on purpose.

The master password must be 15 to 1024 characters long. A sentence of a few random words is
easy to remember and hard to guess. Don't use a password you use anywhere else.

There's no way to recover a forgotten master password. The vault is encrypted with a key made
from it, and the program doesn't store the password or a hash of it anywhere. If you forget it,
the entries are gone.

`init` refuses to overwrite a vault that already exists.

## 3. Commands

Every command except `init` and `generate` first asks for the master password. If it's wrong,
the program waits 2 seconds and prints `error: could not unlock vault`.

### 3.1 Adding an entry

```
pwm add <name> [--generate] [--length N]
```

```
PS> pwm add github
Master password:
Username: javid
Password:
Repeat password:
Notes (optional): school account
Added 'github'.
```

With `--generate` the program makes a random password instead of asking for one. `--length`
sets its length (8 to 128, default 20). A generated password always has lower case and upper
case letters, digits and punctuation.

```
PS> pwm add email --generate --length 24
Master password:
Username: student@example.com
Notes (optional):
Added 'email'.
A random password was generated. Use 'pwm get --copy email' to copy it.
```

### 3.2 Listing entries

```
PS> pwm list
Master password:
email   student@example.com
github  javid
2 entries
```

The list shows names and usernames, never passwords.

### 3.3 Showing an entry and copying its password

```
PS> pwm get github
Master password:
name:      github
username:  javid
password:  ******** (hidden, use --copy)
notes:     school account
created:   2026-12-05T22:04:56Z
modified:  2026-12-05T22:04:56Z
```

The times are in UTC (that's what the `Z` means).

`pwm get github --copy` also copies the password to the clipboard. Paste it where you need it.
After 20 seconds the program clears the clipboard. Press Ctrl+C to clear it right away. If you
copy something else in the meantime, your new clipboard content is left alone.

On Windows the program also asks Windows not to keep the password in the clipboard history
(Win+V) and not to send it to the cloud clipboard.

### 3.4 Changing an entry

```
PS> pwm update github
Master password:
Press Enter to keep the current value.
Username [javid]:
Change the password? [y/N] n
Notes: school account, 2FA on
Updated 'github'.
```

Press Enter at a prompt to keep the current value. `pwm update <name> --generate` replaces
the password with a new random one without asking.

### 3.5 Deleting an entry

```
PS> pwm delete email
Master password:
Delete 'email'? This cannot be undone. [y/N] y
Deleted 'email'.
```

Anything other than `y` or `yes` cancels.

### 3.6 Generating a password without saving it

```
pwm generate [--length N]
```

The password is copied to the clipboard and cleared after 20 seconds, the same as
`get --copy`. It's never printed. This command doesn't need the vault or the master password.

### 3.7 Changing the master password

```
PS> pwm change-master
Master password:
New master password:
Repeat new master password:
Master password changed. The vault was encrypted again with a new key.
```

The vault gets a new random salt and a new key, and everything is encrypted again. The old
master password stops working right away.

### 3.8 Using a different vault file

Put `--vault PATH` before the command name:

```
pwm --vault D:\backup\work.json list
```

The path must end in `.json`. The default vault is `~/.pwmanager/vault.json`
(on Windows `C:\Users\<you>\.pwmanager\vault.json`).

## 4. Rules for what you type

The program checks everything you type before it uses it.

- Entry names: 1 to 64 characters, only letters A-Z and a-z, digits and `. _ @ -`.
  For example `github`, `bank.ee`, `work-email`. No spaces.
- Username: up to 256 characters.
- Password: 1 to 1024 characters. It's stored exactly as typed.
- Notes: up to 1024 characters.
- Master password: 15 to 1024 characters.
- `--length`: a whole number from 8 to 128, written with normal digits.

Usernames, notes and passwords can contain any normal letters, also non-English ones like `ü`
or `名`. Control characters (for example the Escape character) and invisible characters (for
example the right-to-left override U+202E or the zero-width space U+200B) are refused, because
they can change what the terminal shows or make text look like something it isn't.

## 5. Files pwm creates

Next to the vault (by default in `~/.pwmanager/`):

- `vault.json`: the encrypted vault. Only the header (format, settings, salt, nonce) is
  readable. The entries, including their names, are encrypted.
- `vault.json.lock`: an empty file. It's locked while a command uses the vault, so two `pwm`
  commands can't change the vault at the same time.
- `pwm.log`: the audit log. One line per event (for example a failed unlock), never a
  password, username, note or entry name. When it reaches 1 MiB it's moved to `pwm.log.1`.

Only your user account can open these files. On Linux they get mode 0600, and the default
folder `~/.pwmanager` gets 0700. On Windows they get an access list with only your account on
it. If you use `--vault` with a folder that already exists (your Desktop, for example), the
folder is left as it is, but the files `pwm` makes inside it are still private. `pwm` refuses to use a file
that belongs to another user. If one of your own files has too open permissions (for example
a vault copied from somewhere else), `pwm` fixes the permissions and writes that to the log.

### Backups

To back up your vault, copy `vault.json` somewhere safe. The copy is encrypted, so it's fine to
keep it on a USB stick or in cloud storage. You still need the master password to open it.
Keep in mind that a backup keeps the master password that was valid when you made it.

## 6. Messages

| Message | What it means |
|---|---|
| `could not unlock vault` | The master password is wrong, or the vault file was changed or damaged. For safety the program doesn't say which. |
| `no vault found at ... (run 'pwm init' first)` | There's no vault at that path yet. |
| `a vault already exists at ...` | `init` won't overwrite an existing vault. |
| `no entry called '<name>'` | Check the name with `pwm list`. |
| `an entry called '<name>' already exists (use update)` | Names are unique. |
| `the passwords do not match` | The two passwords you typed were different. Nothing was saved. |
| `the vault is being used by another pwm command, try again` | Another `pwm` command has the vault open. Wait for it to finish. |
| `... belongs to another user` | The file is owned by a different user account. `pwm` won't use it. |
| `vault path must end in .json` | Use a path that ends in `.json`. |
| `... must not contain control or invisible characters` | Remove the special character and try again. |
| `cancelled` | You pressed Ctrl+C (or closed the input). Nothing was saved. |
| `unexpected error` | Something went wrong that the program didn't expect. Details aren't shown on purpose. Only the type of error is written to `pwm.log`. |

Exit codes: 0 when the command worked, 1 for an error, 2 for wrong arguments, 130 when you
cancel with Ctrl+C.

## 7. Good habits

- Lock your computer when you walk away. The program protects the file, not a computer that
  someone else is using.
- Don't run `pwm` as administrator or root. It doesn't need it.
- Keep at least one backup of `vault.json`.
- `pwm` can't protect you from malware or a keylogger running under your own account, and an
  administrator of the computer can read any file. Use it on a computer you trust.

## 8. Problems and fixes

- `activate` gives "running scripts is disabled on this system": run
  `Set-ExecutionPolicy -Scope Process RemoteSigned -Force` in the same window first.
- `pwm` isn't found: the virtual environment isn't active. Run the `activate` line again.
- `no clipboard tool found (install wl-clipboard, xclip or xsel)` on Linux: install one of them,
  for example `sudo apt install xclip`.
- The master password is lost: there's no recovery. Create a new vault with `pwm init` (move or
  delete the old `vault.json` first).
