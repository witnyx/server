import { useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";

/**
 * Shows a new upload key once (ruling 15). The key lives in this dialog's props and nowhere else: not in storage,
 * not in the query cache. The copy button uses the clipboard only; when it is not there or refuses, the key's
 * text is selected so the person can copy it by hand. Only "Done" closes it: an outside click or Escape would throw
 * the key away (R14).
 */
export function KeysNewKeyDialog({ keyText, onClose }: { keyText: string; onClose: () => void }) {
  const code = useRef<HTMLElement>(null);
  const [status, setStatus] = useState<string | null>(null);

  function selectKey() {
    const node = code.current;
    const selection = globalThis.getSelection();
    if (node !== null && selection !== null) {
      const range = document.createRange();
      range.selectNodeContents(node);
      selection.removeAllRanges();
      selection.addRange(range);
    }
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(keyText);
      setStatus("Copied");
    } catch {
      selectKey();
      setStatus("The key is selected. Press Ctrl+C or Cmd+C to copy it.");
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        showCloseButton={false}
        onInteractOutside={(event) => event.preventDefault()}
        onEscapeKeyDown={(event) => event.preventDefault()}
      >
        <DialogHeader>
          <DialogTitle>Your new upload key</DialogTitle>
          <DialogDescription>
            Copy this key now. You will not see it again. If you lose it, revoke it and create another.
          </DialogDescription>
        </DialogHeader>
        <code ref={code} className="block rounded-md border bg-muted p-3 font-mono text-sm break-all select-all">
          {keyText}
        </code>
        {status !== null && (
          <p role="status" className="text-sm">
            {status}
          </p>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={() => void copy()}>
            Copy key
          </Button>
          <Button onClick={onClose}>Done</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
