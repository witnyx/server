import { createFileRoute } from "@tanstack/react-router";
import { MonthlySummarySwitch } from "@/components/MonthlySummarySwitch";
import { ServicesAddForm } from "@/components/ServicesAddForm";
import { ServicesTable } from "@/components/ServicesTable";

/** The services, a form to add one (ruling 19), and the person's monthly summary switch (plan C5B2, ruling 11). */
export const Route = createFileRoute("/")({
  component: ServicesPage,
});

function ServicesPage() {
  return (
    <div className="flex flex-col gap-6">
      <h1 className="text-2xl font-semibold">Services</h1>
      <ServicesTable />
      <ServicesAddForm />
      <MonthlySummarySwitch />
    </div>
  );
}
