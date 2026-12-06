/**
 * Probes Fastly Compute (the JavaScript runtime of @fastly/js-compute, run by
 * Viceroy), which responds with the result.
 */

import { runProbe } from "./runner.ts";

/** The event of a request, as Fastly Compute gives it to the handler. */
interface FetchEvent extends Event {
  respondWith(response: Response | Promise<Response>): void;
}

addEventListener("fetch", (event) => {
  (event as FetchEvent).respondWith(
    runProbe().then((result) =>
      new Response(JSON.stringify(result), {
        headers: { "content-type": "application/json" },
      })
    ),
  );
});
