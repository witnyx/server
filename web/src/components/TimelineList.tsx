import type { Schemas } from "@/api/client";
import { useTimeline } from "@/api/queries";
import { ServicesLoadError } from "@/components/ServicesLoadError";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { formatTime } from "@/lib/format";

/** A service's deploys and upload gaps, newest first. A gap is marked as a gap; it is never left out. */
export function TimelineList({ serviceId }: { serviceId: string }) {
  const timeline = useTimeline(serviceId);
  let content;
  if (timeline.isPending) {
    content = <p className="text-muted-foreground">Loading</p>;
  } else if (timeline.isError && timeline.data === undefined) {
    content = <ServicesLoadError error={timeline.error} />;
  } else {
    const events = timeline.data?.pages.flatMap((page) => page.events) ?? [];
    content = (
      <>
        {events.length === 0 ? (
          <p className="text-muted-foreground">No deploys yet.</p>
        ) : (
          <ol className="flex flex-col gap-2">
            {events.map((event) => (
              <li key={event.seq} className="rounded-md border p-3">
                <TimelineRow event={event} />
              </li>
            ))}
          </ol>
        )}
        {timeline.isFetchNextPageError && (
          <p role="alert" className="text-destructive">
            Older events could not be loaded. Please try again.
          </p>
        )}
        {timeline.hasNextPage && (
          <Button
            variant="outline"
            className="self-start"
            disabled={timeline.isFetchingNextPage}
            onClick={() => void timeline.fetchNextPage()}
          >
            Show older
          </Button>
        )}
      </>
    );
  }
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-lg font-semibold">Timeline</h2>
      {content}
    </section>
  );
}

function TimelineRow({ event }: { event: Schemas["TimelineEvent"] }) {
  if (event.gap !== null) {
    const gap = event.gap;
    return (
      <div className="flex flex-col gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="destructive">Upload gap</Badge>
          <span>{formatTime(event.recordedAt)}</span>
        </div>
        <p>
          A {gap.event} upload for {gap.environment} failed in your CI and was not received.
        </p>
        <p className="text-muted-foreground">
          {gap.commit === null ? "No commit given." : `Commit ${gap.commit}.`}
          {gap.failedAt !== null && ` Failed at ${formatTime(gap.failedAt)}.`}
          {gap.reason !== null && ` Reason given: ${gap.reason}.`}
        </p>
      </div>
    );
  }
  const deploy = event.deploy;
  if (deploy === null) {
    return <span>{formatTime(event.recordedAt)}</span>;
  }
  return (
    <div className="flex flex-col gap-1">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="secondary">{deploy.event === "release" ? "Release" : "Deploy"}</Badge>
        <span>{deploy.environment}</span>
        <span>{formatTime(event.recordedAt)}</span>
      </div>
      <p className="text-muted-foreground">
        {deploy.commit === null ? "No commit given." : `Commit ${deploy.commit}.`} {deploy.components} components
        ({deploy.sbomFormat}), {deploy.report ? "with a vulnerability report" : "no vulnerability report"}. Key{" "}
        {deploy.apiKeyPrefix}.
      </p>
    </div>
  );
}
