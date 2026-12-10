import { createFileRoute, Link } from "@tanstack/react-router";
import { ApiFailure } from "@/api/client";
import { useService } from "@/api/queries";
import { ExportForm } from "@/components/ExportForm";
import { ServicePageAlerts } from "@/components/ServicePageAlerts";
import { ServicePageFindings } from "@/components/ServicePageFindings";
import { ServicesLoadError } from "@/components/ServicesLoadError";
import { TimelineList } from "@/components/TimelineList";
import { formatTime } from "@/lib/format";

/** The service: its environments, open findings, timeline, alert switch, keys link and export form (ruling 19). */
export const Route = createFileRoute("/services/$serviceId/")({
  component: ServicePage,
});

function ServicePage() {
  const { serviceId } = Route.useParams();
  const service = useService(serviceId);
  let body;
  if (service.isPending) {
    body = <p className="text-muted-foreground">Loading</p>;
  } else if (service.isError) {
    body =
      service.error instanceof ApiFailure && service.error.status === 404 ? (
        <p>This service was not found</p>
      ) : (
        <ServicesLoadError error={service.error} />
      );
  } else {
    const { name, environments, alerts } = service.data;
    body = (
      <>
        <h2 className="text-xl font-semibold">{name}</h2>
        <section className="flex flex-col gap-2">
          <h2 className="text-lg font-semibold">Environments</h2>
          {environments.length === 0 ? (
            <p className="text-muted-foreground">No deploys yet.</p>
          ) : (
            <ul>
              {environments.map((environment) => (
                <li key={environment.name}>
                  {environment.name}: last deploy {formatTime(environment.lastDeployAt)}
                </li>
              ))}
            </ul>
          )}
        </section>
        <ServicePageFindings serviceId={serviceId} />
        <TimelineList serviceId={serviceId} />
        <ServicePageAlerts serviceId={serviceId} alerts={alerts} />
        <p>
          <Link to="/services/$serviceId/keys" params={{ serviceId }} className="underline">
            Upload keys
          </Link>
        </p>
        <ExportForm scope="service" serviceId={serviceId} />
      </>
    );
  }
  return (
    <div className="flex flex-col gap-6">
      <h1 className="text-2xl font-semibold">Service</h1>
      {body}
    </div>
  );
}
