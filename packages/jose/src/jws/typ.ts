// This module has nothing but function declarations, as ../bytes.ts.

import { JoseError } from "../errors.ts";
import { ownOf } from "../own.ts";

/**
 * Gives a media type as one to compare (RFC 7515, Section 4.1.9): with
 * "application/", which "typ" may omit, and the type and the subtype in lower
 * case, which is ASCII alone. The parameters after ";" are left as they are:
 * their values are compared with their case, and they are not parsed, so
 * their names are as well, which tells two of one media type apart only where
 * they differ, and never takes one for another.
 */
function mediaTypeOf(typ: string): string {
  const i = typ.indexOf(";");
  const type = (i < 0 ? typ : typ.slice(0, i))
    .replace(/[A-Z]/g, (c) => c.toLowerCase()) + (i < 0 ? "" : typ.slice(i));
  return typ.includes("/") ? type : `application/${type}`;
}

/**
 * Checks the option `typ` of {@link verifyJws}, which may be anything from a
 * caller without the types.
 *
 * @param opts The options, which are an object if they are not undefined.
 * @returns The option, or undefined if it is not given.
 * @throws {JoseError} if it is given and is not a non-empty string.
 */
export function typOf(opts: object | undefined): string | undefined {
  const typ = opts === undefined ? undefined : ownOf(opts, "typ");
  if (typ !== undefined && (typeof typ !== "string" || typ === "")) {
    throw new JoseError("typ must be a non-empty string");
  }
  return typ as string | undefined;
}

/**
 * Checks that "typ" of a header is the media type which is expected, as
 * media types are compared: whatever the case of the letters of the type and
 * the subtype, and with or without "application/". A header which has no "typ" is rejected.
 *
 * @param header The header.
 * @param typ The media type, e.g. "JWT".
 * @throws {JoseError} if "typ" is not the media type.
 */
export function checkTyp(header: Record<string, unknown>, typ: string): void {
  const value = ownOf(header, "typ");
  // One which is written as the expected one is the same media type, which
  // most are: only another string is made a media type of, to be compared.
  if (
    typeof value !== "string" ||
    value !== typ && mediaTypeOf(value) !== mediaTypeOf(typ)
  ) {
    throw new JoseError(`"typ" must be "${typ}"`);
  }
}
