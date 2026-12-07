// This module has nothing but function declarations, as ../bytes.ts.

/**
 * Reads a DateTime: a string of the Internet Date/Time Format (RFC 3339,
 * Section 5.6), with "T" and "Z" in upper case, as the registered claims
 * have to have them (Registered Claims of the specification).
 *
 * A fraction of a second of any number of digits is taken, and so is any
 * offset: only the moment which they tell is used. A leap second ("60") is
 * rejected, which the runtime does not count.
 *
 * @param value What may be a DateTime.
 * @returns The seconds since 1970-01-01T00:00:00Z, or undefined if the
 *   value is not a DateTime.
 */
export function secondsOf(value: unknown): number | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  // "\d" is an ASCII digit, as the pattern has no flag "u".
  const m =
    /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d+)?(?:Z|([+-])(\d\d):(\d\d))$/
      .exec(value);
  if (m === null) {
    return undefined;
  }
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number);
  const offsetHour = Number(m[9] ?? 0);
  const offsetMinute = Number(m[10] ?? 0);
  if (
    hour > 23 || minute > 59 || second > 59 ||
    offsetHour > 23 || offsetMinute > 59
  ) {
    return undefined;
  }
  // The year is set as it is: `Date.UTC` takes the years before 100 for the
  // ones of the 20th century.
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second);
  // A day which the month does not have is one of another month by now.
  if (date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) {
    return undefined;
  }
  const offset = (offsetHour * 60 + offsetMinute) * 60;
  return date.getTime() / 1000 + Number(`0${m[7] ?? ""}`) -
    (m[8] === "-" ? -offset : offset);
}
