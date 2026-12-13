/**
 * How the pages write the API's times and durations (ruling 12). Times stay in UTC, as the evidence records them,
 * so a page reads the same everywhere and in every test. A value that does not have the expected form is shown
 * as it came.
 */

const TIME = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}):\d{2}(?:\.\d+)?Z$/;
const DURATION = /^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)(?:\.\d+)?S)?$/;

/** A finding's `state` in words: `not_applicable` becomes `not applicable`; the others are words already. */
export function formatState(state: string): string {
  return state.replaceAll("_", " ");
}

/** `2026-11-18T09:05:07.123Z` becomes `2026-11-18 09:05 UTC`. */
export function formatTime(time: string): string {
  const match = TIME.exec(time);
  return match === null ? time : `${match[1]} ${match[2]} UTC`;
}

/** `2026-11-18T09:05:07.123Z` becomes `2026-11-18`: for a time known only to the day (`dayPrecision`). */
export function formatDate(time: string): string {
  const match = TIME.exec(time);
  return match?.[1] ?? time;
}

/** A Java `Duration` (`PT51H12M`) becomes `2 d 3 h 12 min`; under a minute, seconds (`45 s`). */
export function formatDuration(duration: string): string {
  const match = DURATION.exec(duration);
  if (match === null || duration === "PT") {
    return duration;
  }
  const totalHours = Number(match[1] ?? 0);
  const minutes = Number(match[2] ?? 0);
  const seconds = Number(match[3] ?? 0);
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  const parts = [
    days > 0 ? `${days} d` : null,
    hours > 0 ? `${hours} h` : null,
    minutes > 0 ? `${minutes} min` : null,
  ].filter((part) => part !== null);
  return parts.length > 0 ? parts.join(" ") : `${seconds} s`;
}
