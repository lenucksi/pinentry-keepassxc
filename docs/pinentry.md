# Handling the pinentry side

gpg-agent talks to a pinentry over stdin/stdout using the Assuan protocol.
`pinentry-keepassxc` sits in the middle: it starts the real `pinentry` as a
child and forwards everything, except for three commands:

- `SETKEYINFO <keygrip>` — remembered; the keygrip identifies the entry.
  `SETKEYINFO --clear` clears it.
- `GETPIN` — the passphrase is looked up in KeePassXC under `gpg://<keygrip>`.
  On success the answer is `D <escaped passphrase>` followed by `OK`. On any
  error the command is forwarded to the child pinentry, which shows the normal
  dialog.
- `BYE` — forwarded, then the child is waited for and the process exits.

Data lines are percent-escaped (`%`, CR, LF) as the Assuan protocol requires.
A pinentry that cannot be started is not fatal: the wrapper answers the
handshake itself and reports `ERR 83886179 cancelled` for `GETPIN`, so gpg
fails instead of hanging.
