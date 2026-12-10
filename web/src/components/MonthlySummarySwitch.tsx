import { useMe, useSummarySubscription } from "@/api/queries";
import { Switch } from "@/components/ui/switch";

/**
 * The person's own switch for the tenant's monthly summary by email (plan C5B2, ruling 11). `GET /api/v1/me` says
 * whether it is on. The owner may have turned it on with an admin command; the person may turn it off here all the
 * same, since both write the same row.
 */
export function MonthlySummarySwitch() {
  const me = useMe();
  const subscription = useSummarySubscription();
  const on = me.data?.monthlySummary === true;
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-lg font-semibold">Monthly summary</h2>
      <p className="text-muted-foreground">
        A monthly email about the month before: deploys recorded, findings, the median time to fix, gaps and source
        coverage.
      </p>
      <div className="flex items-center gap-3">
        <Switch
          id="monthly-summary"
          aria-label="Email me the monthly summary"
          checked={on}
          disabled={subscription.isPending}
          onCheckedChange={(checked) => subscription.mutate(checked)}
        />
        <span>{on ? "On" : "Off"}</span>
      </div>
      {subscription.isError && (
        <p role="alert" className="text-destructive">
          The monthly summary setting was not changed. Please try again.
        </p>
      )}
    </section>
  );
}
