#!/bin/sh
# Runs the tests of the packages in the browsers (Chromium, Firefox and
# WebKit, with Playwright), each from the copy of its test under npm/test/,
# which dnt.ts makes. Playwright and esbuild are the ones of npm/package.json,
# for all the packages: the npm packages have to be built first
# (`deno task dnt`), and the tools and the browsers installed (`npm ci` and
# `npx playwright install` in npm/).
set -eu

# esbuild, for the "minify:*" tasks, and playwright
PATH="$(pwd)/npm/node_modules/.bin:${PATH}"
export PATH

# test <package> <bundle>...
# The test page imports the bundles of the npm packages from pages/src/. The
# results are written next to the test: by default they would be written next
# to the nearest package.json, which is the one of npm/, for every package.
test_package() {
  name="$1"
  shift
  dir="npm/test/webpqc-${name}/runtimes/browsers"
  for bundle in "$@"; do
    deno task -q "minify:webpqc-${bundle}" > "${dir}/pages/src/${bundle}.js"
  done
  (cd "$dir" && playwright test --output test-results)
}

test_package mlkem mlkem
test_package mldsa mldsa
test_package hqc hqc
test_package slhdsa slhdsa
test_package fndsa fndsa
test_package jose jose
# It has no test page: the test serves the bundles and the files next to its
# directory.
for bundle in cose mldsa; do
  deno task -q "minify:webpqc-${bundle}" \
    > "npm/test/webpqc-cose/runtimes/${bundle}.js"
done
(
  cd npm/test/webpqc-cose/runtimes/browsers
  playwright test --output test-results
)
# The post-quantum component is not a part of the package: ML-KEM is bundled
# next to it.
test_package hybridkem hybridkem mlkem
test_package paseto paseto
