#!/bin/sh
# Runs the tests of the packages on Bun: each test server
# (packages/<name>/test/runtimes/bun/src/index.js) is served by Bun, and the
# test next to it, which Deno runs, asks it. Bun is taken from PATH, and
# esbuild is the one of npm/package.json: the npm packages have to be built
# first (`deno task dnt`), and the tools installed (`npm ci` in npm/).
set -eu

root=$(pwd)
# esbuild, for the "minify:*" tasks
PATH="${root}/npm/node_modules/.bin:${PATH}"
export PATH
# The test server is asked directly, by curl below and by the tests, also
# where a proxy is set for HTTP: a proxy would answer in its place.
NO_PROXY="localhost,127.0.0.1,::1${NO_PROXY:+,${NO_PROXY}}"
no_proxy="localhost,127.0.0.1,::1${no_proxy:+,${no_proxy}}"
export NO_PROXY no_proxy

tmp=$(mktemp -d)
pid=

cleanup() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT
# The shell does not run the trap above if a signal ends it: it exits, so
# that it does, and the server does not stay.
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# Whether something has the port: it answers, or it takes the connection
# without answering in a second. curl exits with 7 if nothing takes it.
port_in_use() {
  status=0
  curl -s -o /dev/null --max-time 1 "http://localhost:${1}/" || status=$?
  [ "$status" -ne 7 ]
}

# test <package> <bundle>...
# The test server imports the bundles of the npm packages from the directory
# above its own.
test_package() {
  name="$1"
  shift
  dir="packages/${name}/test/runtimes"
  for bundle in "$@"; do
    deno task -q "minify:webpqc-${bundle}" > "${dir}/${bundle}.js"
  done
  # The port which the server listens on, and which the test asks.
  port=$(sed -n 's/^ *port: \([0-9][0-9]*\),$/\1/p' "${dir}/bun/src/index.js")
  if [ -z "$port" ]; then
    echo "The port of the test server of ${name} is not found." >&2
    exit 1
  fi
  # Otherwise the test would ask whatever has the port, and not the server
  # started here, which fails to listen.
  if port_in_use "$port"; then
    echo "The port ${port} is in use: Bun cannot serve the test of ${name}." >&2
    exit 1
  fi
  (cd "${dir}/bun" && exec bun src/index.js) > "${tmp}/${name}.log" 2>&1 &
  pid=$!
  # Until it answers, for 30 seconds at most.
  started=$(date +%s)
  until curl -s -o /dev/null --max-time 1 "http://localhost:${port}/"; do
    elapsed=$(($(date +%s) - started))
    if [ "$elapsed" -ge 30 ] || ! kill -0 "$pid" 2>/dev/null; then
      cat "${tmp}/${name}.log"
      echo "Bun did not start for ${name}." >&2
      exit 1
    fi
    sleep 1
  done
  # What answers is the server started here.
  if ! kill -0 "$pid" 2>/dev/null; then
    cat "${tmp}/${name}.log"
    echo "Bun did not start for ${name}." >&2
    exit 1
  fi
  if ! (
    cd "${dir}/bun"
    deno test --import-map="${root}/npm/import_map.json" \
      --config="${root}/deno.json" --allow-net "${name}.spec.ts"
  ); then
    cat "${tmp}/${name}.log"
    exit 1
  fi
  if ! kill "$pid" 2>/dev/null; then
    cat "${tmp}/${name}.log"
    echo "Bun stopped during the test of ${name}." >&2
    exit 1
  fi
  wait "$pid" || true
  pid=
}

test_package mlkem mlkem
test_package mldsa mldsa
test_package hqc hqc
test_package slhdsa slhdsa
test_package fndsa fndsa
test_package jose jose
# It has no test server: the check is a script, which Bun runs.
deno task -q bundle:cose
bun packages/cose/test/runtimes/check.js
# The post-quantum component is not a part of the package: ML-KEM is bundled
# next to it.
test_package hybridkem hybridkem mlkem
test_package paseto paseto
