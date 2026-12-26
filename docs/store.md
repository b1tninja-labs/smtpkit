# The delivery store

This is the contract between the server, which writes mail, and a program that reads it, such as a webmail. A reader
needs only this page and a file system: it links to nothing here. The writer is `DirStore` in
`crates/smtpkit-server/src/store.rs`; a change to it that breaks a statement below changes this page too.

The layout is this project's own. It looks like Maildir and **no compatibility with Maildir is claimed**: no
description of Maildir has been read. Do not point a Maildir library at it and rely on the result.

## Layout

    <root>/<domain>/<local>/tmp/<name>    a message being written
    <root>/<domain>/<local>/new/<name>    a delivered message

`<root>` is configured by the operator, the same for writer and reader. A mailbox `local@domain` has the two
directory names `<domain>` and `<local>`, both in lower case. A mailbox gets its directories at its first delivery,
so a missing directory means no mail, not an error.

### Mailbox names

A reader that builds a path from a user's address must fold ASCII upper case to lower and then accept only these,
before touching the file system:

- `local`: 1 to 64 of `a-z 0-9 . _ + -`, starting and ending with a letter or digit, without `..`.
- `domain`: at most 255 characters, dot-separated labels of 1 to 63 of `a-z 0-9 -`, each starting and ending with a
  letter or digit.
- neither `local`, up to its first dot, nor any label of `domain` is a Windows device name: `con`, `prn`, `aux`,
  `nul`, `com0` to `com9`, `lpt0` to `lpt9`.

Anything else is not a mailbox of this store. A mail address may write its domain with U-labels (RFC 6531); its
directory is that of the A-labels, `xn--...`, so a reader converts before the above.

## Long messages

The server holds the first mebibyte of a message in memory. What is longer it writes, while receiving and storing it,
to a file in `<root>/.spool/`. Such a file is no message and no business of a reader's. On Unix it has no name by the
time anything is written to it, and on Windows the system deletes it when it is closed, so a refused message or a
server that stops leaves none behind. The directory stays. Each connection may need up to `max-message-size` there,
besides the space of the copies in `tmp`; when it cannot be written the message is refused for now (451).

A program that uses `DirStore`, or writes its own `Delivery`, hands over a long message with
`Delivery::deliver_from`. A `Delivery` that defines only `deliver` is given the whole message in memory.

## Names

A name is four decimal numbers joined by dots:

    <seconds since 1970, at least 12 digits>.<nanoseconds, 9 digits>.<process id>.<counter>

It matches `^[0-9]{12,}\.[0-9]{9}\.[0-9]+\.[0-9]+$`. Sorting by the first two fields sorts by the time the server
gave the delivery; the server's clock can be wrong or step back, so treat that order as a hint.

A name is unique among the files in one mailbox's `tmp` and `new`: the writer reserves it by creating `tmp/<name>`
exclusively and then checks that `new/<name>` does not exist, so it never replaces a message. One delivery to several
mailboxes uses one name in all of them. The same name in two mailboxes is not a promise that the content is shared:
the copies are separate files.

## File content

The octets the server stored, unchanged: the trace header fields it added, then the message as received, with the
transfer's dot-stuffing removed and CRLF line endings. It can hold 8-bit and UTF-8 octets. **Where the operator has set
`binarymime on`**, the body after the header section can hold any octets, NUL and bare CR or LF among them, and need
not end with CRLF. It can be empty. It has not
been checked to be a well-formed message. **Everything in it comes from a stranger**: parse it as hostile input and
never turn it into markup unescaped.

## Writing, atomicity and durability

For each recipient the writer creates `tmp/<name>`, writes it and flushes it to the disk. When all are written it
renames each into `new`. A file in `new` is therefore complete from the moment it is visible, and is never changed.

Over SMTP, a delivery succeeds for all of its recipients or fails for all (over LMTP each recipient is a delivery of
its own, answered separately): on a failure the writer removes what it had placed
and the sender is told to try again. Two consequences:

- **A message can disappear from `new` shortly after it appeared**, when a later recipient of the same delivery
  failed. A reader treats a file that is gone as deleted, not as an error.
- If removing also fails, the writer reports that, a copy stays, and the sender's retry adds a second one.

A crash, or power loss, in the middle of a delivery can leave:

- files in `tmp`, complete or partial, which nothing reads or removes;
- a complete message in the `new` of some recipients and not others. No success was reported, so the sender retries
  and those recipients get it twice.

A crash after the last rename and before the sender hears of it gives every recipient a second copy. A file in `new`
is never partial.

What "flushed" means depends on the system:

| System | File content | The rename and new directories |
|---|---|---|
| Unix | `fsync` of the file | `fsync` of each directory; a file system that answers that it cannot (`EINVAL`, unsupported) is taken as it is |
| Windows | the file's buffers are flushed | each renamed file is flushed again, and each directory is opened for writing and flushed |

On Windows the two steps rest on different ground. Microsoft's "File Caching" page says that file system metadata is
cached and that to store a change of it "the file must either be flushed or be opened with
`FILE_FLAG_WRITE_THROUGH`"; hence the second flush of the file. A directory is flushed with `FlushFileBuffers` on a
handle from `CreateFile` with `FILE_FLAG_BACKUP_SEMANTICS`; that call succeeds on NTFS, but the "Directory Handles"
page does not list it among those a directory handle takes. The server's account needs write access to the
directories it flushes: without it, delivery fails with a temporary error rather than going on unflushed.

None of this survives a disk or a file system that reports a flush it has not done. Durability has not been tested by
cutting power on any system.

## Quota

Where the operator has set a quota (`max-account-bytes`, `DirStore::with_byte_quota`), what a mailbox holds is the sum
of the sizes of the regular files of its `new` whose names match the pattern above. `tmp` and other entries are not
counted. Another writer that adds files to `new` under such names is therefore counted. See `docs/config.md`.

## What a reader may do

- List `<root>/<domain>/<local>/new`.
- Read a regular file there whose name matches the pattern above.
- Delete such a file. A deleted message is not brought back.

## What a reader must not do, and must ignore

- Ignore `tmp` entirely: never read, list or delete there.
- Ignore every entry whose name does not match the pattern or is not a lower-case mailbox name, any other directory
  or file anywhere in the store, and anything in `new` that is not a regular file. Later versions may add entries.
- Do not follow symbolic links or junctions inside the store.
- Do not create, rename, move or change anything in the store. Keep read marks, folders and indexes elsewhere.

## Permissions and links

The server refuses to deliver when a domain, mailbox, `tmp` or `new` directory is a symbolic link (on Windows, also a
junction) or anything but a directory. `<root>` itself may be a link the operator made. The check cannot stop someone
who is able to change the store while a delivery runs, so only the server and its readers may have write access.

On Unix the server creates directories with mode 0770 and files with 0640, both reduced by its umask, and nothing for
others. A reader running as another user needs the store's group, and to delete it needs write access to `new`, which
the server's umask must then leave (007 does, 022 does not). On Windows the files inherit the access list of
`<root>`, and a reader holding a file open can keep it from being removed.
