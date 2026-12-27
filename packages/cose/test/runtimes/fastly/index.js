import { run } from "../runtime.js";

addEventListener("fetch", (event) => {
  const path = new URL(event.request.url).pathname;
  event.respondWith(
    path === "/cwt"
      ? run().then((body) => new Response(body)).catch((error) =>
        new Response("ng: " + String(error), { status: 500 })
      )
      : Promise.resolve(new Response("not found", { status: 404 })),
  );
});
