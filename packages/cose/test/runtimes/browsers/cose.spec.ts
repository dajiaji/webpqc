import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";

// Serve the same minified npm modules as the other runtime tests.
const scripts = new Map(["runtime.js", "smoke.js", "cose.js", "mldsa.js"].map(
  (name) => ["/" + name, readFileSync("../" + name, "utf8")],
));
test("ML-DSA-65 COSE round trip", async ({ page }) => {
  await page.route("https://cose.test/**", (route) => {
    const body = scripts.get(new URL(route.request().url()).pathname);
    return body !== undefined
      ? route.fulfill({ contentType: "text/javascript", body })
      : route.fulfill({
        contentType: "text/html",
        body: `<body><script type="module">
          import {run} from "./runtime.js";
          document.body.textContent = await run();
        </script></body>`,
      });
  });
  await page.goto("https://cose.test/");
  await expect(page.locator("body")).toHaveText("ok");
});
