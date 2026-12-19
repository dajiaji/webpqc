import { expect, it } from "vitest";
import * as cose from "../../../../../npm/webpqc-cose/esm/mod.js";
import * as mldsa from "../../../../../npm/webpqc-mldsa/esm/mod.js";
import { exercise } from "../smoke.js";

it("verifies typed CWTs in workerd", async () => {
  expect(await exercise(cose, mldsa)).toBe("ok");
});
