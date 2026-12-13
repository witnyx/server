import { createFileRoute, Link } from "@tanstack/react-router";
import { ApiFailure } from "@/api/client";
import { useFinding } from "@/api/queries";
import { FindingEvents } from "@/components/FindingEvents";
import { FindingExport } from "@/components/FindingExport";
import { FindingKnownWhen } from "@/components/FindingKnownWhen";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { formatDuration, formatState, formatTime } from "@/lib/format";

/** The finding: its events, known-when, response times and the export of its vulnerability (rulings 14 and 17). */
export const Route = createFileRoute("/findings/$findingId")({
  component: FindingPage,
});

function FindingPage() {
  const { findingId } = Route.useParams();
  const query = useFinding(findingId);
  if (query.isPending) {
    return (
      <div className="flex flex-col gap-4">
        <h1 className="text-2xl font-semibold">Finding</h1>
        <p className="text-muted-foreground">Loading</p>
      </div>
    );
  }
  if (query.isError) {
    const notFound = query.error instanceof ApiFailure && query.error.status === 404;
    // the server's fixed sentence for a history too large to read names the setting; no other message is shown here
    const tooLarge = query.error instanceof ApiFailure && query.error.code === "history_too_large";
    return (
      <div className="flex flex-col gap-4">
        <h1 className="text-2xl font-semibold">Finding</h1>
        <Alert variant={notFound ? "default" : "destructive"} role="status">
          <AlertDescription>
            {notFound
              ? "This finding was not found"
              : tooLarge && query.error instanceof ApiFailure
                ? query.error.message
                : "The finding could not be loaded. Please try again later."}
          </AlertDescription>
        </Alert>
      </div>
    );
  }
  const { finding, events, knownWhen, response } = query.data;
  return (
    <div className="flex flex-col gap-8">
      <section className="flex flex-col gap-3">
        <h1 className="text-2xl font-semibold">Finding</h1>
        <div className="flex flex-wrap gap-2">
          <Badge variant="secondary">{formatState(finding.state)}</Badge>
          {finding.exploited && <Badge variant="destructive">exploited</Badge>}
          {finding.notAffected && <Badge variant="outline">not affected</Badge>}
        </div>
        <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1">
          <dt className="text-muted-foreground">Service</dt>
          <dd>
            <Link to="/services/$serviceId" params={{ serviceId: finding.serviceId }} className="underline">
              {finding.serviceName}
            </Link>
          </dd>
          <dt className="text-muted-foreground">Environment</dt>
          <dd>{finding.environment}</dd>
          <dt className="text-muted-foreground">Identifiers</dt>
          <dd>{finding.ids.join(", ")}</dd>
          <dt className="text-muted-foreground">Package URL</dt>
          <dd className="break-all">{finding.packageUrl ?? "not known"}</dd>
          <dt className="text-muted-foreground">Opened</dt>
          <dd>{formatTime(finding.openedAt)}</dd>
          <dt className="text-muted-foreground">Closed</dt>
          <dd>{finding.closedAt === null ? "still open" : formatTime(finding.closedAt)}</dd>
        </dl>
      </section>
      <section className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">What happened</h2>
        <FindingEvents events={events} />
      </section>
      <section className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">When it was known</h2>
        <FindingKnownWhen rows={knownWhen} />
      </section>
      <section className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">Response times</h2>
        <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1">
          <dt className="text-muted-foreground">First alert</dt>
          <dd>{response.firstAlertAt === null ? "none yet" : formatTime(response.firstAlertAt)}</dd>
          <dt className="text-muted-foreground">Acknowledged</dt>
          <dd>{response.acknowledgedAt === null ? "not yet" : formatTime(response.acknowledgedAt)}</dd>
          <dt className="text-muted-foreground">Closed</dt>
          <dd>{response.closedAt === null ? "not yet" : formatTime(response.closedAt)}</dd>
          <dt className="text-muted-foreground">Time to acknowledge</dt>
          <dd>{response.timeToAcknowledge === null ? "not yet" : formatDuration(response.timeToAcknowledge)}</dd>
          <dt className="text-muted-foreground">Time to fix</dt>
          <dd>{response.timeToFix === null ? "not yet" : formatDuration(response.timeToFix)}</dd>
        </dl>
        <p className="text-sm text-muted-foreground">
          Time to fix runs from the first alert, or from the opening when no alert was sent.
        </p>
      </section>
      <FindingExport ids={finding.ids} />
    </div>
  );
}
