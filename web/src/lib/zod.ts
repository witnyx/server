import { z } from "zod";

/**
 * Zod for the web app's forms. Import `z` from here, never from "zod". By default zod compiles an object schema
 * into code built from text, and even its check for whether it may do so is reported by the browser under the
 * CSP (ruling 6, no 'unsafe-eval'), which fails the end-to-end console check. Jitless, it checks values directly.
 */
z.config({ jitless: true });

export { z };
