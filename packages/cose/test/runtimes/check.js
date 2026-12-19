// Run directly on Bun and LLRT.
import { run } from "./runtime.js";

try {
  const result = await run();
  if (result !== "ok") throw new Error(result);
  console.log("COSE:", result);
} catch (error) {
  console.error(error);
  process.exit(1);
}
