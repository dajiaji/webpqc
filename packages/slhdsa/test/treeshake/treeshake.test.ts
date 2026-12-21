// Deno-only regression tests. dnt runs the tests directly under test/.
import { assertEquals } from "@std/assert";

const limits = {
  keygen: 2500,
  sign: 5000,
  verify: 4200,
  sha2: 5000,
  fallback: 24000,
};
for (const [entry, limit] of Object.entries(limits)) {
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
    for (const marker of ["Uint32Array(50)", "_signInternal"]) {
      assertEquals(code.includes(marker), entry === "fallback", marker);
    }
    assertEquals(
      stdout.length <= limit,
      true,
      `${stdout.length} bytes > ${limit} bytes`,
    );
  });
}
