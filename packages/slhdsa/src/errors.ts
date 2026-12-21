/**
 * The base error class of slhdsa.
 */
export class SlhDsaError extends Error {
  /** Wrap the reason an operation failed. */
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

    this.name = this.constructor.name;
  }
}
