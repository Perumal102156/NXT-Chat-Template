LAN CHAT UPDATE: GROUP CREATION + IMAGE ZOOM

Added in this update
--------------------
1. Create a group from the left sidebar using "Create a group".
2. Enter a group name and select at least one other active user.
3. The creator is stored as the group owner; selected users are stored as members.
4. Group conversations appear in the chat list only for their members.
5. Images already displayed inline in chat can be clicked to open a viewer.
6. Viewer controls: zoom in, zoom out, reset to 100%, close, Escape key, and mouse-wheel zoom.
7. Existing message, read receipt, delete, attachment, and management archive logic is retained.

Database compatibility
----------------------
The app adds the conversations.created_by and conversation_members.member_role
columns using ALTER TABLE when missing. Existing rows are not intentionally
deleted or replaced by this migration.

IMPORTANT BEFORE UPDATING
-------------------------
1. Stop the Flask app.
2. Make a backup copy of chat.db.
3. Back up the uploads folder.
4. Keep your existing separate management archive folder/database.
5. Copy the updated app.py and templates/Chat.html into the existing project
   folder, or if extracting into a new folder, copy the existing chat.db and
   uploads folder into that new LANChat_updated folder before starting it.
6. Do NOT use a blank chat.db from another package and do NOT delete your
   existing chat.db or uploads folder.

Startup
-------
Install dependencies from requirements.txt if not already installed:
    python -m pip install -r requirements.txt

Set the same persistent FLASK_SECRET_KEY used by the existing installation
(do not generate a new one for each launch), and set:
    LANCHAT_ARCHIVE_DIR=D:\LANChatArchive

Then run:
    python app.py

The archive directory must remain separate from the employee chat database.
