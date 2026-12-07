import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

describe("Bun", () => {
  for (
    const path of [
      "/mlkem768-x25519",
      "/mlkem768-x25519/x25519",
      "/mlkem768-p256",
      "/mlkem1024-p384",
    ]
  ) {
    describe(`GET ${path}`, () => {
      it("should return ok", async () => {
        const res = await fetch(`http://localhost:3006${path}`);
        assertEquals("ok", await res.text());
      });
    });
  }
});
