import { testServer } from "../server.js";

// Fastly Compute (@fastly/js-compute), run by Viceroy: see
// scripts/test_fastly.sh.
addEventListener("fetch", (event) => {
  event.respondWith(testServer(event.request));
});
