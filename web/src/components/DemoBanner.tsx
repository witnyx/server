import { useInstance } from "@/api/queries";

/**
 * The demo's strip (plan M9c, ruling M9c-10): shown above every state of the shell when the instance says it is a
 * demo, and nothing otherwise. Until the instance answers, or if it fails, it is not shown.
 */
export function DemoBanner() {
  const { demo } = useInstance();
  if (!demo) {
    return null;
  }
  return (
    <div role="note" className="border-b bg-muted px-4 py-2 text-center text-sm">
      Demo: sample data that is deleted when the demo stops. The vulnerability data is a recording, not live.
    </div>
  );
}
