import { Link } from "@tanstack/react-router";
import { useServices } from "@/api/queries";
import { ServicesLoadError } from "@/components/ServicesLoadError";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatTime } from "@/lib/format";

/**
 * The tenant's services: the name links to its page; how many findings need attention (open, and not marked not
 * affected by a report: the API's openFindings); each environment's last deploy time. The service page lists every
 * open finding, those marked not affected too, so this column does not call itself "Open findings".
 */
export function ServicesTable() {
  const services = useServices();
  if (services.isPending) {
    return <p className="text-muted-foreground">Loading</p>;
  }
  if (services.isError) {
    return <ServicesLoadError error={services.error} />;
  }
  if (services.data.services.length === 0) {
    return <p className="text-muted-foreground">No services yet. Add your first service below.</p>;
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Service</TableHead>
          <TableHead>Need attention</TableHead>
          <TableHead>Last deploy</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {services.data.services.map((service) => (
          <TableRow key={service.id}>
            <TableCell>
              <Link to="/services/$serviceId" params={{ serviceId: service.id }} className="font-medium underline">
                {service.name}
              </Link>
            </TableCell>
            <TableCell>{service.openFindings}</TableCell>
            <TableCell>
              {service.environments.length === 0 ? (
                <span className="text-muted-foreground">No deploys yet</span>
              ) : (
                <ul>
                  {service.environments.map((environment) => (
                    <li key={environment.name}>
                      {environment.name}: {formatTime(environment.lastDeployAt)}
                    </li>
                  ))}
                </ul>
              )}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
