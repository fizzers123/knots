/**
 * Calendar days as the browser sees them (the contexts run in Europe/Zurich), for the
 * date fields of the staff portal.
 */
const ZURICH = new Intl.DateTimeFormat("en-CA", {
  timeZone: "Europe/Zurich",
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
});

/** `YYYY-MM-DD` in Zurich, `offset` days from today. */
export function zurichDay(offset: number, now: number = Date.now()): string {
  return ZURICH.format(new Date(now + offset * 86_400_000));
}
