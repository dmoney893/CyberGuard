import { useEffect, useRef, useState } from "react";
import { supabase } from "../lib/supabase";
import { organizationError } from "../lib/organizationData";

export default function DeleteAnnouncementDialog({
  announcement,
  organizationId,
  onClose,
  onDeleted,
}: {
  announcement: { id: string; title: string };
  organizationId: string;
  onClose: () => void;
  onDeleted: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const submitting = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    const element = dialog.current;
    if (element && !element.open) element.showModal();
  }, []);

  async function remove() {
    if (submitting.current) return;
    submitting.current = true;
    setBusy(true);
    setError("");
    try {
      const { data, error } = await supabase!
        .from("cg_general_announcements")
        .delete()
        .eq("organization_id", organizationId)
        .eq("id", announcement.id)
        .select("id");
      if (error) throw error;
      if (!data?.length)
        throw new Error("Announcement was not deleted. Check your admin permissions and refresh.");
      onDeleted();
    } catch (cause) {
      setError(organizationError(cause, "Could not delete this announcement."));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <dialog
      ref={dialog}
      className="team-notice-dialog announcement-delete-dialog"
      aria-labelledby="announcement-delete-title"
      aria-describedby="announcement-delete-description"
      onClose={onClose}
      onCancel={(event) => { if (submitting.current) event.preventDefault(); }}
    >
      <form onSubmit={(event) => { event.preventDefault(); void remove(); }} aria-busy={busy}>
        <p className="notice-eyebrow">TEAM NOTICES</p>
        <h2 id="announcement-delete-title">Delete announcement?</h2>
        <p className="announcement-delete-name">{announcement.title}</p>
        <p id="announcement-delete-description">
          This permanently removes the announcement. You can archive it instead to keep a record.
        </p>
        {error && <p className="notice-error" role="alert">{error}</p>}
        <div className="notice-actions">
          <button type="button" autoFocus disabled={busy} onClick={() => dialog.current?.close()}>Cancel</button>
          <button className="announcement-delete-confirm" type="submit" disabled={busy}>
            {busy ? "Deleting…" : "Delete announcement"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
