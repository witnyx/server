import { Link } from "@tanstack/react-router";
import { useFindings } from "@/api/queries";
import { ServicesLoadError } from "@/components/ServicesLoadError";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatState, formatTime } from "@/lib/format";

/** The open findings of one service (acknowledged ones and ones marked not affected included). */
export function ServicePageFindings({ serviceId }: { serviceId: string }) {
  const findings = useFindings({ service: serviceId });
  let content;
  if (findings.isPending) {
    content = <p className="text-muted-foreground">Loading</p>;
  } else if (findings.isError) {
    content = <ServicesLoadError error={findings.error} />;
  } else if (findings.data.findings.length === 0) {
    content = <p className="text-muted-foreground">No open findings.</p>;
  } else {
    content = (
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Vulnerability</TableHead>
            <TableHead>Environment</TableHead>
            <TableHead>Package</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Opened</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {findings.data.findings.map((finding) => (
            <TableRow key={finding.id}>
              <TableCell>
                <Link to="/findings/$findingId" params={{ findingId: finding.id }} className="font-medium underline">
                  {finding.ids.join(", ")}
                </Link>
              </TableCell>
              <TableCell>{finding.environment}</TableCell>
              <TableCell className="break-all">{finding.packageUrl ?? "unknown package"}</TableCell>
              <TableCell>
                <div className="flex flex-wrap gap-1">
                  <Badge variant="outline">{formatState(finding.state)}</Badge>
                  {finding.exploited && <Badge variant="destructive">Exploited</Badge>}
                  {finding.notAffected && <Badge variant="secondary">Not affected</Badge>}
                </div>
              </TableCell>
              <TableCell>{formatTime(finding.openedAt)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  }
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-lg font-semibold">Open findings</h2>
      {content}
    </section>
  );
}
