# sha3

Shared SHA-3 (Keccak) implementation based on
[noble-hashes](https://github.com/paulmillr/noble-hashes).

## Generating local copies

This internal module ships with the packages that use it. To generate the local
copies after cloning, run the following from the repository root.

```sh
deno task sync:sha3
```

The test and build tasks run [sync_sha3.ts](../../scripts/sync_sha3.ts)
automatically. The script lists the files each package needs and copies them
into its `src/sha3/` directory.

## Contributing

Edit [the shared source](./src/) here. Git ignores the generated copies. Keep
`"!src/sha3/"` in each package's `publish.exclude` so JSR includes them. The
[hash tests](../mlkem/test/hashes.test.ts) live in `mlkem`.
