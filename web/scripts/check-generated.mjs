// Part of `pnpm run check` (plan C5A, A30): the committed generated files must be exactly what the tools write.
// It regenerates src/api/schema.d.ts (openapi-typescript, from openapi.json) and src/routeTree.gen.ts (tsr, from
// src/routes) in a temporary folder, and fails when either differs from the committed file. It changes nothing.
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = dirname(dirname(fileURLToPath(import.meta.url)));
const work = mkdtempSync(join(tmpdir(), "witnyx-web-check-"));

/** Runs one of the web app's own tools, from node_modules/.bin, and stops on a failure. */
function run(tool, args, cwd) {
  const result = spawnSync(join(web, "node_modules", ".bin", tool), args, { cwd, encoding: "utf8" });
  if (result.status !== 0) {
    process.stderr.write(`${result.stdout ?? ""}${result.stderr ?? ""}`);
    throw new Error(`check: ${tool} failed`);
  }
}

let stale = [];
try {
  run("openapi-typescript", [join(web, "openapi.json"), "-o", join(work, "schema.d.ts")], web);
  // The route tree is written beside a copy of the routes, so its import paths are the committed file's.
  cpSync(join(web, "src", "routes"), join(work, "src", "routes"), { recursive: true });
  cpSync(join(web, "tsr.config.json"), join(work, "tsr.config.json"));
  run("tsr", ["generate"], work);
  stale = [
    ["src/api/schema.d.ts", join(work, "schema.d.ts")],
    ["src/routeTree.gen.ts", join(work, "src", "routeTree.gen.ts")],
  ]
    .filter(([committed, fresh]) => readFileSync(join(web, committed), "utf8") !== readFileSync(fresh, "utf8"))
    .map(([committed]) => committed);
} finally {
  rmSync(work, { recursive: true, force: true });
}

if (stale.length > 0) {
  for (const file of stale) {
    process.stderr.write(`check: ${file} is not what the generator writes now.\n`);
  }
  process.stderr.write('Run "pnpm --dir web run generate", then commit the generated files.\n');
  process.exit(1);
}
console.log("check: src/api/schema.d.ts and src/routeTree.gen.ts are up to date");
