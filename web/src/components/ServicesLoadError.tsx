import { ApiFailure } from "@/api/client";
import { Alert, AlertDescription } from "@/components/ui/alert";

/**
 * Says why a page could not read something. An ApiFailure carries the server's fixed message, which is safe to
 * show; a request that got no answer gets a fixed line of our own. Never outside text. It is a status, not an
 * alert: the shell's own alerts (a failed sign-out) stay the only ones a page test finds by that role.
 */
export function ServicesLoadError({ error }: { error: unknown }) {
  const text =
    error instanceof ApiFailure ? error.message : "Witnyx could not be reached. Please try again later.";
  return (
    <Alert variant="destructive" role="status">
      <AlertDescription>{text}</AlertDescription>
    </Alert>
  );
}
