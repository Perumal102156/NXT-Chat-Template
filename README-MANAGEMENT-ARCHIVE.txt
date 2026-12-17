LAN CHAT - SEPARATE MANAGEMENT ARCHIVE
=======================================

DESIGN SELECTED
- Separate office server / NAS share for archive data.
- 365-day retention, automatically purged after 365 days.
- Cloud backup is not configured in this release.
- Employees can delete messages from chat views, but archived originals remain until retention expiry.
- Archive page is available to application administrators at /admin/archive.
- Archive stores message send, edit, read receipt, delete-for-me, delete-for-everyone, and archive-access events.
- Archived attachments are copied to the archive share before the live message is committed.
- Messages and edits/deletions are blocked if the archive share is unavailable (fail-closed).

IMPORTANT: CONFIGURE THE SEPARATE SERVER SHARE BEFORE STARTING
-------------------------------------------------------------
The archive path must be a writable network share on a different physical server/NAS, for example:
    \\FILESERVER\LANChatArchive

Do not use a mapped drive letter (such as Z:) for a Windows service or scheduled task.
Use the UNC path and run the chat server under a Windows account that has Modify permission
on the archive share AND its NTFS folder permissions.

For a CMD session, before running app.py:
    set LANCHAT_ARCHIVE_DIR=\\FILESERVER\LANChatArchive
    set FLASK_SECRET_KEY=YOUR_EXISTING_PERSISTENT_SECRET_KEY
    python app.py

Replace FILESERVER with the actual file server name and share name. Keep your existing
FLASK_SECRET_KEY unchanged across restarts. Do not put the secret in HTML or commit it.

RETENTION
---------
Archive events and archived attachment copies older than 365 days are removed automatically
when the application starts and when archive events are written/read. Set an appropriate
backup/snapshot retention policy on the NAS too. This code does not configure NAS snapshots.

SECURITY / EVIDENCE LIMITATIONS
------------------------------
- The archive is separate from chat.db and uploads. Keep archive share permissions restricted
  to the chat-server service account and authorized management/IT staff.
- This release includes a SHA-256 event hash chain to help detect changes to retained events.
  It is tamper-evident, not mathematically immutable. For stronger evidence preservation, enable
  NAS snapshots/WORM or immutable backup retention and restrict server/NAS administrators.
- The archive is not cloud-backed in this release.
- Read receipts record that an account marked a message read; they do not prove a human read,
  understood, or acknowledged the message.
- Only new events after this update is deployed can be archived. It cannot reconstruct messages
  that were deleted before deployment or recover records absent from the supplied database.
- Archive access is currently limited to role='admin'. Use a separately controlled management
  account and do not give ordinary employees admin credentials.

SAFE INSTALLATION
-----------------
1. Stop the existing chat server.
2. Back up the complete current project folder, chat.db, uploads, and FLASK_SECRET_KEY.
3. Extract this update into a NEW test folder. Do not overwrite the live project yet.
4. Copy your current working chat.db and uploads folder into the test folder only after backing up.
5. Configure LANCHAT_ARCHIVE_DIR to the UNC share above.
6. Ensure the share is reachable and writable from the server PC under the same Windows account
   that starts Python. Test by creating/deleting a temporary file in the share.
7. Install requirements from requirements.txt if needed, then run python app.py.
8. Log in as an admin and open /admin/archive. Send a test message, edit it, read it from another
   account, then delete for everyone. Verify that the archive shows the original content, reads,
   deletion event, and archived attachment if applicable.
9. Test with the archive share disconnected: sending/editing/deleting should be blocked with an
   error instead of silently losing audit records.
10. Only after testing should you plan the live cutover.

DATABASE NOTE
-------------
The supplied ZIP's chat.db had only the users table and two user rows. It did not include the
full message/conversation tables. Do not use that database to replace your working database.
