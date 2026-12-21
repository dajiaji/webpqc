import * as m from "./slhdsa.js";
import { check, suitesOf } from "./browsers/pages/check.js";

const suites = suitesOf(m);

export async function testServer(request) {
  const path = new URL(request.url).pathname;
  const suite = suites[path];
  if (!suite) return new Response("ng: invalid path", { status: 404 });
  try {
    await check(suite);
    return new Response("ok");
  } catch (e) {
    return new Response("ng: " + String(e));
  }
}
