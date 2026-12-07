import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

describe("Bun", () => {
  for (
    const path of [
      "/v5/local",
      "/v5/public",
      "/v6/local",
      "/v6/public",
    ]
  ) {
    describe(`GET ${path}`, () => {
      it("should return ok", async () => {
        const res = await fetch(`http://localhost:3007${path}`);
        assertEquals("ok", await res.text());
      });
    });
  }
});
