import { testServer } from "../server.js";

// A plain script, not the test runner of LLRT (`llrt test`), which exits with
// 0 even if a test fails (v0.10.0-beta).
const PATHS = [
  "/mlkem768-x25519",
  "/mlkem768-x25519/x25519",
  "/mlkem768-p256",
  "/mlkem1024-p384",
];

let failed = false;
for (const path of PATHS) {
  const res = await testServer(new Request(`http://localhost${path}`));
  const text = await res.text();
  console.log(`GET ${path}: ${text}`);
  if (text !== "ok") {
    failed = true;
  }
}
if (failed) {
  process.exit(1);
}
