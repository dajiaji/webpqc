#!/bin/sh
# Runs the tests of the packages on Cloudflare Workers (workerd), each from
# the copy of its test under npm/test/, which dnt.ts makes next to the built
# package. Vitest, Wrangler and TypeScript are the ones of npm/package.json,
# for all the packages: the npm packages have to be built first
# (`deno task dnt`), and the tools installed (`npm ci` in npm/).
set -eu

tools="$(pwd)/npm/node_modules/.bin"

for name in mlkem mldsa hqc slhdsa fndsa jose cose hybridkem paseto; do
  (
    cd "npm/test/webpqc-${name}/runtimes/cloudflare"
    "${tools}/tsc" --noEmit
    "${tools}/vitest" run
  )
done
