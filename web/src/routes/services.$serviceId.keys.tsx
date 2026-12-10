import { createFileRoute, Link } from "@tanstack/react-router";
import { useState } from "react";
import { ApiFailure } from "@/api/client";
import { useCreateKey, useKeys, useRevokeKey } from "@/api/queries";
import { KeysNewKeyDialog } from "@/components/KeysNewKeyDialog";
import { KeysRevokeDialog } from "@/components/KeysRevokeDialog";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatTime } from "@/lib/format";

/** The service's upload keys: list, create (shown once) and revoke (ruling 15). */
export const Route = createFileRoute("/services/$serviceId/keys")({
  component: KeysPage,
});

function isNotFound(error: unknown): boolean {
  return error instanceof ApiFailure && error.status === 404;
}

/** The server's sentence for a key refused at a limit; it names the limit and its number. */
function limitMessage(error: unknown): string | null {
  return error instanceof ApiFailure && error.code === "limit_reached" ? error.message : null;
}

function createFailureText(error: unknown): string {
  if (isNotFound(error)) {
    return "This service was not found";
  }
  return limitMessage(error) ?? "The key could not be created. Please try again.";
}

function KeysPage() {
  const { serviceId } = Route.useParams();
  const keys = useKeys(serviceId);
  const create = useCreateKey(serviceId);
  const revoke = useRevokeKey(serviceId);
  // The new key is held here only while its dialog is open.
  const [newKey, setNewKey] = useState<string | null>(null);
  const [revoking, setRevoking] = useState<string | null>(null);

  function closeNewKey() {
    setNewKey(null);
    create.reset();
  }

  function confirmRevoke(prefix: string) {
    revoke.mutate(prefix, { onSettled: () => setRevoking(null) });
  }

  const heading = (
    <div className="flex flex-col gap-1">
      <h1 className="text-2xl font-semibold">Upload keys</h1>
      <Link to="/services/$serviceId" params={{ serviceId }} className="text-sm underline">
        Back to the service
      </Link>
    </div>
  );

  if (keys.isPending) {
    return (
      <div className="flex flex-col gap-4">
        {heading}
        <p className="text-muted-foreground">Loading</p>
      </div>
    );
  }
  if (keys.isError) {
    return (
      <div className="flex flex-col gap-4">
        {heading}
        <Alert variant={isNotFound(keys.error) ? "default" : "destructive"} role="status">
          <AlertDescription>
            {isNotFound(keys.error) ? "This service was not found" : "The keys could not be loaded. Please try again later."}
          </AlertDescription>
        </Alert>
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-4">
      {heading}
      <p className="text-muted-foreground">
        Your build pipeline sends deploys to this service with an upload key. A key is shown once, when you create it.
      </p>
      <div>
        <Button
          disabled={create.isPending}
          onClick={() => create.mutate(undefined, { onSuccess: (created) => setNewKey(created.key) })}
        >
          Create a key
        </Button>
      </div>
      {create.isError && (
        <Alert variant="destructive">
          <AlertDescription>
            {createFailureText(create.error)}
          </AlertDescription>
        </Alert>
      )}
      {revoke.isError && !isNotFound(revoke.error) && (
        <Alert variant="destructive">
          <AlertDescription>The key could not be revoked. Please try again.</AlertDescription>
        </Alert>
      )}
      {keys.data.keys.length === 0 ? (
        <p>This service has no keys yet.</p>
      ) : (
        <Table aria-label="Keys">
          <TableHeader>
            <TableRow>
              <TableHead>Key</TableHead>
              <TableHead>Created</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {keys.data.keys.map((key) => (
              <TableRow key={key.prefix}>
                <TableCell className="font-mono">{key.prefix}</TableCell>
                <TableCell>{formatTime(key.createdAt)}</TableCell>
                <TableCell>{key.revokedAt === null ? "Active" : `Revoked ${formatTime(key.revokedAt)}`}</TableCell>
                <TableCell>
                  {key.revokedAt === null && (
                    <Button variant="outline" size="sm" aria-label={`Revoke key ${key.prefix}`} onClick={() => setRevoking(key.prefix)}>
                      Revoke
                    </Button>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {newKey !== null && <KeysNewKeyDialog keyText={newKey} onClose={closeNewKey} />}
      {revoking !== null && (
        <KeysRevokeDialog
          prefix={revoking}
          busy={revoke.isPending}
          onConfirm={() => confirmRevoke(revoking)}
          onCancel={() => setRevoking(null)}
        />
      )}
    </div>
  );
}
