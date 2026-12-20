import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

describe("Bun", () => {
  const SETS = ["128s", "128f", "192s", "192f", "256s", "256f"];
  for (
    const path of ["shake", "sha2"].flatMap((hash) =>
      SETS.map((set) => `/${hash}${set}`)
    )
  ) {
    describe(`GET ${path}`, () => {
      it("should return ok", async () => {
        const res = await fetch(`http://localhost:3003${path}`);
        assertEquals("ok", await res.text());
      });
    });
  }
});
