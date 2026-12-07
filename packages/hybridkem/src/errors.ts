/**
 * The base error class of hybridkem.
 */
export class HybridKemError extends Error {
  /**
   * @param e The error, or the message of the error, which this one wraps.
   */
  public constructor(e: unknown) {
    let message: string;

    if (e instanceof Error) {
      message = e.message;
    } else if (typeof e === "string") {
      message = e;
    } else {
      message = "";
    }
    super(message);

    // A literal, not `this.constructor.name`, which a minifier renames.
    this.name = "HybridKemError";
  }
}
