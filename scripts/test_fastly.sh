#!/bin/sh
# Runs the tests of the packages on Fastly Compute: each test server
# (packages/<name>/test/runtimes/fastly/index.js) is compiled to WebAssembly
# with js-compute-runtime (@fastly/js-compute) and served by Viceroy, the
# local runtime of Fastly Compute. Both are taken from PATH, and the npm
# packages have to be built first (`deno task dnt`).
set -eu

port="${FASTLY_PORT:-7676}"
origin="http://127.0.0.1:${port}"
tmp=$(mktemp -d)
pid=
failed=0

cleanup() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

# test <package> <minify task> <path>...
test_package() {
  name="$1"
  task="$2"
  shift 2
  dir="packages/${name}/test/runtimes"
  deno task -q "minify:${task}" > "${dir}/${name}.js"
  js-compute-runtime "${dir}/fastly/index.js" "${tmp}/${name}.wasm"
  viceroy serve --addr "127.0.0.1:${port}" "${tmp}/${name}.wasm" \
    > "${tmp}/${name}.log" 2>&1 &
  pid=$!
  # Until it listens: compiling the module takes a while.
  tries=0
  until curl -s -o /dev/null "${origin}/"; do
    tries=$((tries + 1))
    if [ "$tries" -gt 120 ] || ! kill -0 "$pid" 2>/dev/null; then
      cat "${tmp}/${name}.log"
      echo "Viceroy did not start for ${name}." >&2
      exit 1
    fi
    sleep 1
  done
  for path in "$@"; do
    body=$(curl -sS "${origin}${path}" || true)
    echo "${name}: GET ${path}: ${body}"
    if [ "$body" != "ok" ]; then
      failed=1
    fi
  done
  kill "$pid"
  wait "$pid" || true
  pid=
}

test_package mlkem webpqc-mlkem /mlkem512 /mlkem768 /mlkem1024
test_package mldsa webpqc-mldsa /mldsa44 /mldsa65 /mldsa87
test_package hqc webpqc-hqc /hqc1 /hqc3 /hqc5
test_package slhdsa webpqc-slhdsa /shake128f /shake192f /shake256f /sha2128f /sha2192f /sha2256f
test_package fndsa webpqc-fndsa /fndsa512 /fndsa1024
test_package jose webpqc-jose /mldsa /mlkem /slhdsa /jws
deno task -q minify:webpqc-mldsa > packages/cose/test/runtimes/mldsa.js
test_package cose webpqc-cose /cwt
# The post-quantum component is not a part of the package: ML-KEM is bundled
# next to it. Only the path with X25519 in TypeScript: Fastly Compute has
# neither X25519 nor ECDH in the Web Cryptography API (@fastly/js-compute
# 4.4.2).
deno task -q minify:webpqc-mlkem > packages/hybridkem/test/runtimes/mlkem.js
test_package hybridkem webpqc-hybridkem /mlkem768-x25519/x25519
# Not /v5/local: Fastly Compute has neither HKDF nor AES-CTR, which "v5.local"
# takes from the Web Cryptography API (@fastly/js-compute 4.4.2).
test_package paseto webpqc-paseto /v5/public /v6/local /v6/public

if [ "$failed" -ne 0 ]; then
  cat "${tmp}"/*.log
  exit 1
fi
