import { createFileRoute, Link } from "@tanstack/react-router";
import { useServices } from "@/api/queries";
import { ServicesAddForm } from "@/components/ServicesAddForm";

/**
 * The first steps after a sign-up (plan M7; clean-slate spec section 8.4): add a service, then make its upload key.
 * Any signed-in person may open it again; it reads only the tenant's services.
 */
export const Route = createFileRoute("/welcome")({
  component: WelcomePage,
});

function WelcomePage() {
  const services = useServices();
  return (
    <div className="flex flex-col gap-6">
      <h1 className="text-2xl font-semibold">Your workspace is ready</h1>
      <p className="text-muted-foreground">
        Two steps start your record: add the service you deploy, then make an upload key for your pipeline.
      </p>
      <ServicesAddForm />
      <section className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">Make an upload key</h2>
        {services.data === undefined || services.data.services.length === 0 ? (
          <p className="text-muted-foreground">Add a service first. Its upload keys are on its own page.</p>
        ) : (
          <ul className="flex flex-col gap-1">
            {services.data.services.map((service) => (
              <li key={service.id}>
                <Link to="/services/$serviceId/keys" params={{ serviceId: service.id }} className="underline">
                  Upload keys for {service.name}
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
