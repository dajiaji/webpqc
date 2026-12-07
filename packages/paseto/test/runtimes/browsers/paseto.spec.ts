import { expect, test } from "@playwright/test";

test("basic test", async ({ page }) => {
  await page.goto("/");
  await page.click("text=run");
  // "local" and "public" of the two versions, each with its claims.
  await expect(page.locator("id=pass")).toHaveText("4", { timeout: 30000 });
  await expect(page.locator("id=fail")).toHaveText("0");
});
