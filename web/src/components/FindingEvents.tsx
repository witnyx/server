import type { Schemas } from "@/api/client";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatState, formatTime } from "@/lib/format";

type FindingEvent = Schemas["FindingEvent"];

const OPENED_EXPLOITED = "exploited when opened";
const NOT_AFFECTED = /^the report of deploy (\S+) marks it not affected$/;
const DELIVERY = /^delivery (\w+), reason (\w+)$/;
const BY_DEPLOY = /^by deploy (\S+)$/;

/**
 * What an event says, in plain words, from its `type` (the evidence's wire name) and its `detail` (words the
 * server fixes, read exactly as `FindingsController` writes them). A type this page does not know is shown as it
 * came, as text.
 */
export function describeEvent(event: FindingEvent): string {
  const detail = event.detail;
  switch (event.type) {
    case "finding_opened":
      if (detail === null) {
        return "Finding opened";
      }
      return detail === OPENED_EXPLOITED ? "Finding opened, already known to be exploited" : `Finding opened: ${detail}`;
    case "not_affected_recorded": {
      const match = detail === null ? null : NOT_AFFECTED.exec(detail);
      return match === null ? "Marked not affected by a report" : `Marked not affected by the report of deploy ${match[1]}`;
    }
    case "alert_sent": {
      const match = detail === null ? null : DELIVERY.exec(detail);
      return match === null ? "Alert email" : `Alert email: delivery ${match[1]}, reason ${match[2]}`;
    }
    case "alert_acknowledged":
      return "Alert acknowledged";
    case "fixed":
    case "removed":
    case "not_applicable": {
      const match = detail === null ? null : BY_DEPLOY.exec(detail);
      const closed = `Closed as ${formatState(event.type)}`;
      return match === null ? closed : `${closed} by deploy ${match[1]}`;
    }
    default:
      return detail === null ? event.type : `${event.type}: ${detail}`;
  }
}

/** Who did it: the system, a person's name, or "erased person". An alert's person is its recipient. */
export function describeActor(event: FindingEvent): string {
  const who = event.actorKind === "person" ? (event.actorName ?? "A person") : event.actorKind === "erased" ? "erased person" : "The system";
  return event.type === "alert_sent" && event.actorKind !== "system" ? `Sent to ${who}` : who;
}

/** The finding's events, oldest first as the server gives them: time, what happened, who. */
export function FindingEvents({ events }: { events: FindingEvent[] }) {
  return (
    <Table aria-label="Events">
      <TableHeader>
        <TableRow>
          <TableHead>Time</TableHead>
          <TableHead>What happened</TableHead>
          <TableHead>Who</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {events.map((event) => (
          <TableRow key={event.seq}>
            <TableCell>{formatTime(event.recordedAt)}</TableCell>
            <TableCell>{describeEvent(event)}</TableCell>
            <TableCell>{describeActor(event)}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
