#!/bin/sh
# Runs the tests of the packages on LLRT: each test
# (packages/<name>/test/runtimes/llrt/index.js) is a script which LLRT runs,
# and which exits with a failure if a check fails. LLRT is taken from PATH,
# and esbuild is the one of npm/package.json: the npm packages have to be
# built first (`deno task dnt`), and the tools installed (`npm ci` in npm/).
set -eu

# esbuild, for the "minify:*" tasks
PATH="$(pwd)/npm/node_modules/.bin:${PATH}"
export PATH

# test <package> <bundle>...
# The test imports the bundles of the npm packages from the directory above
# its own.
test_package() {
  name="$1"
  shift
  dir="packages/${name}/test/runtimes"
  for bundle in "$@"; do
    deno task -q "minify:webpqc-${bundle}" > "${dir}/${bundle}.js"
  done
  echo "${name}:"
  (cd "${dir}/llrt" && llrt index.js)
}

test_package mlkem mlkem
test_package mldsa mldsa
test_package hqc hqc
test_package slhdsa slhdsa
test_package fndsa fndsa
test_package jose jose
# The check which Bun runs too, next to the bundles.
deno task -q bundle:cose
echo "cose:"
llrt packages/cose/test/runtimes/check.js
# The post-quantum component is not a part of the package: ML-KEM is bundled
# next to it.
test_package hybridkem hybridkem mlkem
test_package paseto paseto
