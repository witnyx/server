import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";

/**
 * Asks before a key is revoked: a revoked key stops working at once and cannot be restored. It is an alert dialog
 * (R14), as Radix's own is: a dialog with that role, which an outside click does not close. Escape and "Cancel"
 * close it and revoke nothing.
 */
export function KeysRevokeDialog({
  prefix,
  busy,
  onConfirm,
  onCancel,
}: {
  prefix: string;
  busy: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <Dialog open onOpenChange={(open) => !open && onCancel()}>
      <DialogContent role="alertdialog" showCloseButton={false} onInteractOutside={(event) => event.preventDefault()}>
        <DialogHeader>
          <DialogTitle>Revoke this key?</DialogTitle>
          <DialogDescription>
            The key {prefix} stops working at once: uploads that use it are refused. This cannot be undone.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={onCancel}>
            Cancel
          </Button>
          <Button variant="destructive" disabled={busy} onClick={onConfirm}>
            Yes, revoke
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
