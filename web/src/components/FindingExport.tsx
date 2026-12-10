import { useState } from "react";
import { ExportForm } from "@/components/ExportForm";
import { Label } from "@/components/ui/label";

/**
 * The export of the finding's vulnerability. A finding may carry several identifiers (a CVE and a GHSA, say): with
 * more than one, the person chooses which one the dossier is for.
 */
export function FindingExport({ ids }: { ids: string[] }) {
  const [chosen, setChosen] = useState(ids[0] ?? "");
  const vulnerability = ids.includes(chosen) ? chosen : (ids[0] ?? "");
  return (
    <div className="flex flex-col gap-3">
      {ids.length > 1 && (
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="finding-export-id">Vulnerability</Label>
          <select
            id="finding-export-id"
            className="h-9 w-full max-w-sm rounded-md border bg-transparent px-3 text-sm"
            value={vulnerability}
            onChange={(event) => setChosen(event.target.value)}
          >
            {ids.map((id) => (
              <option key={id} value={id}>
                {id}
              </option>
            ))}
          </select>
        </div>
      )}
      <ExportForm scope="vulnerability" vulnerability={vulnerability} />
    </div>
  );
}
