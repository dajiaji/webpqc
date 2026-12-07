/**
 * The error which the functions of this package throw for an invalid
 * argument, such as a key of another size, and for a token which is not
 * valid.
 */
export class PasetoError extends Error {
  public constructor(message: string) {
    super(message);
    // A literal, not `this.constructor.name`, which a minifier renames.
    this.name = "PasetoError";
  }
}
