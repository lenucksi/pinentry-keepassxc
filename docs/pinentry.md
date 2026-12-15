# Handling the pinentry side

gpg-agent talks to a pinentry over stdin/stdout using the Assuan protocol.
`pinentry-keepassxc` sits in the middle: it starts the real `pinentry` as a
child and forwards everything, except for these commands:

- `OPTION owner=<pid>/<uid> <host>` — remembered; names the requesting process.
- `OPTION allow-external-password-cache` — answered with `OK`, not forwarded.
- `SETDESC` — remembered for the notification, then forwarded.
- `SETKEYINFO n/<keygrip>` — remembered; `src/keyring.rs` finds the
  primary key it belongs to, which identifies the entry.
  `SETKEYINFO --clear` clears it.
- `SETERROR` after a passphrase from KeePassXC — the next `GETPIN` goes to the
  child, because the entry holds a wrong passphrase.
- `GETPIN` — `src/approval.rs` runs the request. A passphrase is answered with
  `D <escaped passphrase>` and `OK`, a denial with `ERR 83886179 cancelled`.
  Only when KeePassXC cannot help is the command forwarded to the child.
- `BYE` — forwarded, then the child is waited for and the process exits.

Data lines are percent-escaped (`%`, CR, LF) as the Assuan protocol requires.
A pinentry that cannot be started is not fatal: the wrapper answers the
handshake itself and reports `ERR 83886179 cancelled` for `GETPIN`, so gpg
fails instead of hanging.

When the client of gpg-agent goes away, the agent sends `SIGINT` to the
pinentry. `src/interrupt.rs` turns that, and `SIGTERM`, into the end of the
request, so the notification closes and the child gets the signal too.
