# Back up and restore ARTEX on Windows

Portable backups from **System → Settings → Backup** contain task data, records, workspaces, and captured evidence. They omit the stored administrator credentials, provider keys, proxy routes, and supported integration credentials. A portable restore keeps the destination's administrator and HTTP Basic Auth settings. A fresh destination enters normal first-time password setup when no administrator password exists.

Portable backups can still contain sensitive engagement data, including secrets that were recorded in traffic, transcripts, notes, or workspace files. Treat exported files as sensitive and restrict access to them.

Use **Download encrypted full backup** for disaster recovery when stored runtime credentials must travel with the backup. Enter a unique backup passphrase and store it separately from the resulting `.tar.zst.age` file. ARTEX can restore this format from the same Backup panel and will ask for the passphrase before it stages the restore. The signing key beside the executable belongs to the local installation.

A restore invalidates the existing administrator sessions. After ARTEX restarts, sign in again and check the last restore status in the Backup panel. For a portable restore, review the reconnection checklist there before resuming paused work. Existing legacy `.tar.zst` backups remain restorable.

If file installation is interrupted after the database commits, ARTEX completes the same restore on the next startup. If startup reports an incomplete restore, keep the hidden restore staging directories in place while diagnosing the error.
