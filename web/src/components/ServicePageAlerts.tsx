import { useAlertSubscription } from "@/api/queries";
import { Switch } from "@/components/ui/switch";

/**
 * The person's own alert switch for this service. `all-services` is set elsewhere for every service, so it shows
 * as on and cannot be changed here (ruling 16).
 */
export function ServicePageAlerts({ serviceId, alerts }: { serviceId: string; alerts: string }) {
  const subscription = useAlertSubscription(serviceId);
  const forAll = alerts === "all-services";
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-lg font-semibold">Alerts</h2>
      <div className="flex items-center gap-3">
        <Switch
          id="service-alerts"
          aria-label="Email me about new findings in this service"
          checked={alerts === "on" || forAll}
          disabled={forAll || subscription.isPending}
          onCheckedChange={(checked) => subscription.mutate(checked)}
        />
        <span>{forAll ? "On for all services" : alerts === "on" ? "On" : "Off"}</span>
      </div>
      {subscription.isError && (
        <p role="alert" className="text-destructive">
          The alert setting was not changed. Please try again.
        </p>
      )}
    </section>
  );
}
