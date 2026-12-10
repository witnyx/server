import type { Schemas } from "@/api/client";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatDate, formatTime } from "@/lib/format";

/** The sightings that say when the vulnerability was known: one row per source, listed or exploited, with its grade. */
export function FindingKnownWhen({ rows }: { rows: Schemas["KnownWhenView"][] }) {
  if (rows.length === 0) {
    return <p className="text-muted-foreground">No source has been recorded as listing this vulnerability.</p>;
  }
  return (
    <div className="flex flex-col gap-2">
      <p className="text-sm text-muted-foreground">
        Observed means a snapshot taken at the time says it. Reconstructed means a history says when it was said. A date
        without a time is known only to the day.
      </p>
      <Table aria-label="Known when">
        <TableHeader>
          <TableRow>
            <TableHead>Source</TableHead>
            <TableHead>Listed or exploited</TableHead>
            <TableHead>When</TableHead>
            <TableHead>Grade</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row) => (
            <TableRow key={`${row.source}/${row.kind}`}>
              <TableCell>{row.source}</TableCell>
              <TableCell>{row.kind === "exploited" ? "Exploited" : "Listed"}</TableCell>
              <TableCell>{row.dayPrecision ? formatDate(row.at) : formatTime(row.at)}</TableCell>
              <TableCell>{row.grade === "reconstructed" ? "Reconstructed" : row.grade === "observed" ? "Observed" : row.grade}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
