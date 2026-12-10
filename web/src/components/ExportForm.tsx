import { useEffect, useRef, useState, type FormEvent } from "react";
import { csrfToken } from "@/api/client";
import { useExportAvailability } from "@/api/queries";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

/** What a dossier export covers: one service over a period, or one vulnerability (ruling 17). */
export type ExportFormProps = { scope: "service"; serviceId: string } | { scope: "vulnerability"; vulnerability: string };

const DAY = /^\d{4}-\d{2}-\d{2}$/;

/** How long the button waits after an export starts, at least, before it takes another (R6). */
const WAIT_MS = 5000;

/**
 * The first problem with a period, in words, or null. `from` and `to` are `uuuu-MM-dd` days, `to` is the last day
 * included and not after `today` (a UTC day). The page checks all of this first (A16). The server refuses only a
 * malformed day and a `from` after `to`; a period that ends after now it cuts at now, so the rule on today is the
 * page's alone.
 */
export function periodProblem(from: string, to: string, today: string): string | null {
  if (!DAY.test(from)) {
    return "Choose the first day (From).";
  }
  if (!DAY.test(to)) {
    return "Choose the last day (To).";
  }
  if (to > today) {
    return "The last day must not be after today (UTC).";
  }
  if (from > to) {
    return "The first day must not be after the last day.";
  }
  return null;
}

/**
 * The export form (ruling 17, A16, A17). It asks whether this instance offers exports. When it does, it is a real
 * form that posts to `/api/v1/exports` and opens the answer in a new tab, so a refusal shows there and this page
 * stays. The heading is there in every state. Every export adds an entry to the tenant's evidence, so one click is
 * one export: after a submit the button waits until this page has its focus back and 5 seconds have passed (R6).
 */
export function ExportForm(props: ExportFormProps) {
  const availability = useExportAvailability();
  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-lg font-semibold">Export a dossier</h2>
      {availability.isPending ? (
        <p className="text-muted-foreground">Loading</p>
      ) : availability.isError ? (
        <p className="text-muted-foreground">Exports could not be checked. Please try again later.</p>
      ) : !availability.data.enabled ? (
        <p>Exports are not available yet</p>
      ) : (
        <ExportFields {...props} />
      )}
    </section>
  );
}

function ExportFields(props: ExportFormProps) {
  const csrf = useRef<HTMLInputElement>(null);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [waiting, setWaiting] = useState(false);
  // Set at once, before React renders the disabled button, so a second submit in the same moment is refused too.
  const sent = useRef(false);
  const today = new Date().toISOString().slice(0, 10);

  useEffect(() => {
    if (!waiting) {
      return;
    }
    let waited = false;
    let away = false;
    const release = () => {
      if (waited && !away) {
        sent.current = false;
        setWaiting(false);
      }
    };
    const left = () => {
      away = true;
    };
    const back = () => {
      away = false;
      release();
    };
    const timer = window.setTimeout(() => {
      waited = true;
      release();
    }, WAIT_MS);
    window.addEventListener("blur", left);
    window.addEventListener("focus", back);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("blur", left);
      window.removeEventListener("focus", back);
    };
  }, [waiting]);

  function submit(event: FormEvent<HTMLFormElement>) {
    if (sent.current) {
      event.preventDefault();
      return;
    }
    if (props.scope === "service") {
      const found = periodProblem(from, to, today);
      setProblem(found);
      if (found !== null) {
        event.preventDefault();
        return;
      }
    }
    // The token is read now, so a cookie renewed since the page loaded is the one that goes. The field has no value
    // prop: React would write it back to empty on the render this submit causes, before the browser reads the form.
    if (csrf.current !== null) {
      csrf.current.value = csrfToken() ?? "";
    }
    sent.current = true;
    setWaiting(true);
  }

  return (
    <form method="post" action="/api/v1/exports" target="_blank" noValidate onSubmit={submit} className="flex flex-col gap-3">
      <input type="hidden" name="_csrf" ref={csrf} />
      <input type="hidden" name="scope" value={props.scope} />
      {props.scope === "service" ? (
        <>
          <input type="hidden" name="service" value={props.serviceId} />
          <div className="flex flex-wrap gap-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="export-from">From</Label>
              <Input
                id="export-from"
                name="from"
                type="date"
                max={today}
                value={from}
                aria-describedby="export-from-hint"
                onChange={(e) => setFrom(e.target.value)}
              />
              <span id="export-from-hint" className="text-xs text-muted-foreground">
                First day included
              </span>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="export-to">To</Label>
              <Input
                id="export-to"
                name="to"
                type="date"
                max={today}
                value={to}
                aria-describedby="export-to-hint"
                onChange={(e) => setTo(e.target.value)}
              />
              <span id="export-to-hint" className="text-xs text-muted-foreground">
                Last day included, in UTC
              </span>
            </div>
          </div>
        </>
      ) : (
        <>
          <input type="hidden" name="vulnerability" value={props.vulnerability} />
          <p>
            Dossier for <span className="font-medium">{props.vulnerability}</span>
          </p>
        </>
      )}
      {problem !== null && (
        <p role="alert" className="text-sm text-destructive">
          {problem}
        </p>
      )}
      <div>
        <Button type="submit" disabled={waiting}>
          Export dossier
        </Button>
      </div>
      <p className="text-sm text-muted-foreground">
        The dossier opens in a new tab as a zip file. It holds the evidence record for what you chose: the deploys and
        their reports, the findings, when each vulnerability was known, the alerts sent and acknowledged, and the files
        to check them. If the new tab shows an error instead, close it: this page stays as it is.
      </p>
    </form>
  );
}
