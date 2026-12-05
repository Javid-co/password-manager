# Live demo

This is the demo for the final presentation. Steps 1 to 9 take about 5 minutes, steps 10 and
11 are extra if there's time. The demo uses a new vault in a temporary folder, so it never
touches a real vault, and anyone can repeat it on Windows with pwm installed.

The output below comes from a run of every step in Windows PowerShell 5.1 on 6 December 2026.
Only the user name, the computer name and the SID are replaced. The IDs in brackets, like (V2),
are the threats from [design.md](design.md) that the step shows.

## Before the presentation

1. Install pwm as described in the [README](../README.md). For step 11 the test tools are needed
   too, see "Running the tests" there.
2. Open PowerShell in the project folder and run:

   ```
   Set-ExecutionPolicy -Scope Process RemoteSigned -Force
   .venv\Scripts\activate
   $v = "$env:TEMP\pwm-demo\vault.json"
   Remove-Item -Recurse -Force "$env:TEMP\pwm-demo" -ErrorAction SilentlyContinue
   ```

   `$v` is the path of the demo vault. pwm creates the `pwm-demo` folder itself and makes it
   private. The last line removes a vault left over from a practice run.
3. Pick a demo master password with at least 15 characters, for example
   `purple train 42 lamp`. It's typed for almost every command, so it should be easy to type.
   A typo gives "could not unlock vault" and costs about 3 seconds.
4. Open Notepad for step 3, and make the PowerShell font big enough for the room.

## 1. Create the vault (M1, M2)

```
pwm --vault $v init
```

Type `short` as the master password:

```
Choose a master password (at least 15 characters). It cannot be recovered.
Master password:
error: master password must be at least 15 characters
```

Run the same command again and type the demo master password twice. Nothing is shown while
it's typed.

```
Created a new vault at C:\Users\<you>\AppData\Local\Temp\pwm-demo\vault.json
```

The master password isn't stored anywhere, not even as a hash. Argon2id turns it into the key.

## 2. Add and read entries (I3, I5)

```
pwm --vault $v add github
```

Username `javid`, a password (twice) and the notes `school account`.

```
pwm --vault $v add email --generate
```

Username `student@example.com`, no notes. The generated password is never shown:

```
Added 'email'.
A random password was generated. Use 'pwm get --copy email' to copy it.
```

```
pwm --vault $v list
pwm --vault $v get github
```

```
email   student@example.com
github  javid
2 entries
```

```
name:      github
username:  javid
password:  ******** (hidden, use --copy)
notes:     school account
created:   2026-12-05T23:01:30Z
modified:  2026-12-05T23:01:30Z
```

## 3. Copy a password (I4)

```
pwm --vault $v get github --copy
```

```
Password copied to the clipboard. It will be cleared in 20 seconds (Ctrl+C to clear now).
Clipboard cleared.
```

While the command waits, paste into Notepad with Ctrl+V to show that the password is there.
After `Clipboard cleared.` paste again: nothing comes out. If something else was copied in the
meantime, pwm leaves it alone.

## 4. What's in the vault file (V1, V4)

```
Get-Content $v
```

The header is readable: format, KDF settings, salt and nonce. Everything else is one long
ciphertext.

```
Select-String github $v
```

This finds nothing, because the entry names are encrypted too.

```
Select-String nonce $v
pwm --vault $v update github
Select-String nonce $v
```

For `update`, press Enter to keep the username, answer `n` and type `school account, 2FA on`
as the notes. Every save uses a new random nonce:

```
C:\Users\<you>\AppData\Local\Temp\pwm-demo\vault.json:13:    "nonce": "JPZUlg3DYiTDYTWx"
C:\Users\<you>\AppData\Local\Temp\pwm-demo\vault.json:13:    "nonce": "jev25TVrr5xrR/vF"
```

## 5. Wrong master password (M5, M6)

```
pwm --vault $v list
```

Type a wrong master password. The answer takes about 3 seconds, because pwm waits 2 seconds
after a failed unlock:

```
error: could not unlock vault
```

## 6. Change the vault file (V2, V3)

```
$orig = Get-Content $v -Raw
$orig -replace '"ciphertext": "....', '"ciphertext": "AAAA' | Set-Content $v -NoNewline
pwm --vault $v list
```

The first 4 characters of the ciphertext are now `AAAA`. The GCM tag no longer matches:

```
error: could not unlock vault
```

```
$orig -replace '"memory_cost": 65536', '"memory_cost": 1024' | Set-Content $v -NoNewline
pwm --vault $v list
```

Now the header asks Argon2id for 1 MiB instead of 64 MiB, which would make guessing much
cheaper. pwm refuses settings below its minimum before Argon2id runs. A wrong password, a
changed ciphertext and a changed header all give the same message.

```
$orig | Set-Content $v -NoNewline
pwm --vault $v list
```

The original file is back, so `list` works again.

## 7. The audit log (L1, L3)

```
Get-Content "$env:TEMP\pwm-demo\pwm.log" -Tail 4
```

Every line is one JSON event. The failed unlocks are there, but no password, username or entry
name:

```
{"ts": "2026-12-05T23:02:08.459Z", "level": "WARNING", "event": "vault.unlock", "outcome": "fail", "reason": "bad_password_or_changed_file", "command": "list", "user": "S-1-5-21-...-1001", "pid": 20680}
```

## 8. Bad input (I1, I2)

```
pwm --vault $v add "my bank!"
pwm --vault $v generate --length 2_0
pwm --vault ..\..\secret.txt list
```

```
pwm add: error: argument name: entry name must be 1-64 characters: letters, digits, . _ @ -
pwm generate: error: argument --length: length must be a whole number from 8 to 128
error: vault path must end in .json
```

All three are refused before the vault is opened. Python's `int()` would accept `2_0`, which is
why the length is checked as text first.

## 9. Who can open the files (A2)

```
icacls $v
```

```
C:\Users\<you>\AppData\Local\Temp\pwm-demo\vault.json <COMPUTER>\<you>:(F)

Successfully processed 1 files; Failed processing 0 files
```

There's one entry: the current user with full control. Nothing is inherited from the folder,
so not even Administrators or SYSTEM are on the list.

## 10. Change the master password (extra)

```
pwm --vault $v change-master
pwm --vault $v list
```

Use a new password, for example `orange boat 17 river`. The vault is encrypted again with a new
salt and key:

```
Master password changed. The vault was encrypted again with a new key.
```

After that, `list` with the old master password gives "could not unlock vault" and the new one
works.

## 11. Run the tests (extra, about 30 seconds)

```
python -m pytest -q
```

```
239 passed, 4 skipped in 18.37s
```

On Windows 4 tests are skipped: two need the right to create symlinks and two check Linux file
modes.

## After the demo

```
Remove-Item -Recurse -Force "$env:TEMP\pwm-demo"
```

## If something goes wrong

- "could not unlock vault" with the right password: check Caps Lock and the keyboard layout.
- "the vault is being used by another pwm command, try again": a `--copy` from step 3 is still
  waiting in another window. Wait for it or press Ctrl+C there.
- "a vault already exists": a vault from a practice run is still there. Run the `Remove-Item`
  line from the setup.
- `pwm` isn't found: the venv isn't active. Run `.venv\Scripts\activate` again.
- PowerShell refuses to run the activate script: run the `Set-ExecutionPolicy` line first.

`tools/console_check.py` runs most of these steps on its own and checks the output, see section 5
of [testing.md](testing.md). It's a good way to make sure everything works before the
presentation.
