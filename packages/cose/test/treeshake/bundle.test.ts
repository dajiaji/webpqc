import { assert, assertStringIncludes } from "@std/assert";

Deno.test("browser bundles omit unused COSE APIs", async () => {
  for (const entry of ["verify", "key"]) {
    const { success, stdout, stderr } = await new Deno.Command("deno", {
      args: [
        "bundle",
        "--minify",
        "--platform",
        "browser",
        import.meta.dirname + "/" + entry + ".ts",
      ],
    }).output();
    const decoder = new TextDecoder();
    assert(success, decoder.decode(stderr));
    const source = decoder.decode(stdout);
    assertStringIncludes(
      source,
      entry === "verify" ? "verifyCoseSign1" : "exportPublicCoseKey",
    );
    for (
      const marker of [
        "maxTokenAge",
        "inconsistent key pair",
        "subtle.digest",
        "wrong signing algorithm",
        entry === "verify" ? "key_ops" : "invalid signature",
      ]
    ) {
      assert(!source.includes(marker), entry + " includes " + marker);
    }
  }
});
