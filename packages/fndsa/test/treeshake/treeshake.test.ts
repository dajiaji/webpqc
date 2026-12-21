import { assertEquals } from "@std/assert";

// Deno only. The fallback imports one operation, never the entire package.
for (
  const [entry, limit] of Object.entries({ factories: 3400, fallback: 15000 })
) {
  Deno.test(`tree shaking: ${entry}`, async () => {
    const { success, stdout, stderr } = await new Deno.Command("deno", {
      args: [
        "bundle",
        "--minify",
        "--platform",
        "browser",
        `${import.meta.dirname}/${entry}.ts`,
      ],
    }).output();
    assertEquals(success, true, new TextDecoder().decode(stderr));
    const code = new TextDecoder().decode(stdout);
    assertEquals(code.includes("pass the option fallback"), true);
    assertEquals(code.includes("Uint32Array(50)"), entry === "fallback");
    assertEquals(
      stdout.length <= limit,
      true,
      `${stdout.length} bytes > ${limit} bytes`,
    );
  });
}
