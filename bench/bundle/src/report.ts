/**
 * Result types and output formatting (console table / Markdown).
 */

import type { BundlerId } from "./bundlers/index.ts";
import type { LibId, Role } from "./libs.ts";
import type { Sizes } from "./measure.ts";
import type { JoseRole, Kind } from "./suites.ts";

export interface LibResult extends Sizes {
  /** Bytes in the minified output per source module (esbuild only). */
  modules?: Record<string, number>;
}

/**
 * A value for each library which implements the algorithm of a suite:
 * `@webpqc` always does.
 */
export type ByLib<T> = Record<"@webpqc", T> & Partial<Record<LibId, T>>;

export interface Result {
  id: string;
  label: string;
  /** `jose` for a JOSE suite, whose libraries and roles are its own. */
  kind: Kind | "jose";
  role: Role | JoseRole;
  packages: ByLib<string[]>;
  /**
   * The libraries whose bundles were measured, but not verified with the
   * others: the runtime which verifies cannot run them.
   */
  unverified?: LibId[];
  sizes: Partial<Record<BundlerId, ByLib<LibResult>>>;
}

export interface Meta {
  /** When the benchmark finished, as an ISO 8601 time (UTC). */
  measuredAt: string;
  revision: string;
  /** Whether the bundles were checked by running them against each other. */
  verified: boolean;
  bundlers: Partial<Record<BundlerId, string>>;
  nobleVersion: string;
  liboqsVersion: string;
  /** The version of `jose` (panva/jose). */
  panvaVersion: string;
  node: string;
}

/** `@webpqc/*` without a fallback, which is compared with `@webpqc` first. */
const NATIVE = { id: "@webpqc/native", name: "native-only" } as const;

/** The libraries which `@webpqc` is compared with, and their report names. */
const OTHERS = [
  NATIVE,
  { id: "@noble/post-quantum", name: "noble" },
  { id: "@oqs/liboqs-js", name: "liboqs" },
  { id: "webcrypto", name: "Web Crypto" },
] as const satisfies readonly { id: LibId; name: string }[];

/**
 * The libraries of the JOSE suites, and their report names: the others are
 * compared with the last one.
 */
const JOSE = [
  { id: "@webpqc", name: "@webpqc" },
  { id: NATIVE.id, name: "@webpqc native-only" },
  { id: "@webpqc/jose", name: "@webpqc/jose only" },
  { id: "jose", name: "panva/jose" },
] as const satisfies readonly { id: LibId; name: string }[];
const [WEBPQC, WEBPQC_NATIVE, WEBPQC_JOSE, PANVA] = JOSE;
/** Those which are compared with `panva/jose`. */
const JOSE_COMPARED = [WEBPQC, WEBPQC_NATIVE, WEBPQC_JOSE];

/** Shown where a library does not implement the algorithm. */
const NONE = "-";

const isJose = (r: Result): boolean => r.kind === "jose";

const fmt = (n: number): string => n.toLocaleString("en-US");
const pkgs = (list: string[]): string =>
  list.map((p) => `\`${p}\``).join(" + ");
/** `a`, `a and b`, or `a, b and c`. */
const enumerate = (list: string[]): string =>
  list.length < 2
    ? list.join("")
    : `${list.slice(0, -1).join(", ")} and ${list.at(-1)}`;
/** @webpqc / the other library. */
const ratio = (
  s: ByLib<LibResult>,
  other: LibId,
  format: "gzip" | "brotli",
): string => {
  const o = s[other];
  return o === undefined ? NONE : (s["@webpqc"][format] / o[format]).toFixed(2);
};

/** A library of a JOSE suite / panva/jose. */
const joseRatio = (
  s: ByLib<LibResult>,
  lib: LibId,
  format: "gzip" | "brotli",
): string => {
  const a = s[lib];
  const o = s[PANVA.id];
  return a === undefined || o === undefined
    ? NONE
    : (a[format] / o[format]).toFixed(2);
};

export function printTable(all: Result[], bundlers: BundlerId[]): void {
  const results = all.filter((r) => !isJose(r));
  const jose = all.filter(isJose);
  for (const format of ["gzip", "brotli"] as const) {
    if (jose.length > 0) {
      console.log(`\n${format} (JOSE)`);
      console.table(
        jose.map((r) => {
          const row: Record<string, string | number> = {
            suite: r.id,
            role: r.role,
          };
          for (const b of bundlers) {
            const s = r.sizes[b]!;
            for (const lib of JOSE) {
              row[`${b} ${lib.name}`] = s[lib.id]?.[format] ?? NONE;
            }
            for (const lib of JOSE_COMPARED) {
              row[`${b} ${lib.name} vs ${PANVA.name}`] = joseRatio(
                s,
                lib.id,
                format,
              );
            }
          }
          return row;
        }),
      );
    }
    if (results.length === 0) continue;
    console.log(`\n${format}`);
    console.table(
      results.map((r) => {
        const row: Record<string, string | number> = {
          suite: r.id,
          role: r.role,
        };
        for (const b of bundlers) {
          const s = r.sizes[b]!;
          row[`${b} @webpqc`] = s["@webpqc"][format];
          for (const o of OTHERS) {
            row[`${b} ${o.name}`] = s[o.id]?.[format] ?? NONE;
            row[`${b} vs ${o.name}`] = ratio(s, o.id, format);
          }
        }
        return row;
      }),
    );
  }
}

export function printModules(
  title: string,
  modules: Record<string, number>,
): void {
  console.log(`\n${title}`);
  for (const [path, bytes] of Object.entries(modules)) {
    console.log(`  ${String(bytes).padStart(7)}  ${path}`);
  }
}

/**
 * What is said of the bundles which were measured, but not verified: a line
 * for each library, with the algorithms.
 */
function unverifiedNotes(results: Result[], meta: Meta): string[] {
  const labels = new Map<LibId, Set<string>>();
  for (const r of results) {
    for (const id of r.unverified ?? []) {
      labels.set(id, (labels.get(id) ?? new Set()).add(r.label));
    }
  }
  return [...labels].map(([id, set]) =>
    `- **not verified**: the bundles of ${
      OTHERS.find((o) => o.id === id)?.name ?? id
    } for ${enumerate([...set])}, which Node.js ${meta.node} cannot run: ` +
    "they are measured only"
  );
}

export function toMarkdown(
  all: Result[],
  meta: Meta,
  bundlers: BundlerId[],
): string {
  const webpqcPackages = [
    ...new Set(all.flatMap((r) => r.packages["@webpqc"])),
  ].map((p) => `\`${p}\``);
  // The JOSE suites have libraries, roles and tables of their own.
  const results = all.filter((r) => !isJose(r));
  const jose = all.filter(isJose);
  const josePackages = [
    ...new Set(jose.flatMap((r) => r.packages["@webpqc"])),
  ].filter((p) => p !== "@webpqc/jose").map((p) => `\`${p}\``);
  const missing = OTHERS.filter((o) =>
    results.some((r) => r.packages[o.id] === undefined)
  ).map((o) => o.name);
  const webpqcOnly = results.some((r) =>
    OTHERS.every((o) => r.packages[o.id] === undefined)
  );
  const lines = [
    "# Bundle size benchmark",
    "",
    `- @webpqc: ${
      enumerate(webpqcPackages)
    }, repository sources @ \`${meta.revision}\`, with the TypeScript ` +
    "fallback of each operation, which the bundles include: they run on " +
    "every runtime",
    ...(results.length > 0
      ? [
        `- ${NATIVE.name}: the same packages without a fallback, for the ` +
        "algorithms which the Web Cryptography API has (ML-KEM, ML-DSA and " +
        "SLH-DSA): the bundles have nothing of the TypeScript " +
        "implementation, and need a runtime which has the algorithm. " +
        `\`vs ${NATIVE.name}\` is what the fallback multiplies the size by`,
        `- noble: \`@noble/post-quantum@${meta.nobleVersion}\``,
        `- liboqs: \`@oqs/liboqs-js@${meta.liboqsVersion}\` (liboqs compiled to ` +
        "WebAssembly); its sizes include the WebAssembly binary, which the " +
        "module of each algorithm embeds",
        "- Web Crypto: no library, the Web Cryptography API of the runtime " +
        "alone (ML-KEM and ML-DSA): what an application which uses no " +
        `library bundles, so its difference to ${NATIVE.name} is what the ` +
        "API of @webpqc costs",
      ]
      : []),
    ...(jose.length > 0
      ? [
        "- JOSE: applications which take and give keys as JWKs. " +
        `${WEBPQC.name}: \`@webpqc/jose\` with the signers and the verifiers ` +
        `of ${enumerate(josePackages)} and their TypeScript fallbacks, ` +
        `which the bundles include. ${WEBPQC_NATIVE.name}: the same without ` +
        "the fallbacks, which needs a runtime that has the algorithm. " +
        `${WEBPQC_JOSE.name}: \`@webpqc/jose\` with a key of the Web ` +
        "Cryptography API in their place, which needs a runtime that has " +
        `the algorithm, as ${PANVA.name} does`,
        `- ${PANVA.name}: \`jose@${meta.panvaVersion}\`, which signs and ` +
        "verifies with the Web Cryptography API of the runtime; a JWK is " +
        "given to it as it is",
      ]
      : []),
    "- `sideEffects: false` is honored for all packages",
    ...(meta.verified
      ? [
        ...(results.length > 0
          ? [
            "- bundles verified by cross-library key derivation, encap/decap and " +
            "sign/verify (liboqs cannot derive a key pair from a seed: its " +
            "keygen bundle generates one, which all the libraries must be able to use)",
          ]
          : []),
        ...unverifiedNotes(results, meta),
        ...(jose.length > 0
          ? [
            "- JOSE bundles verified by cross-library JWK Thumbprints, and by " +
            "signing and verifying JWSs and JWTs, with a key pair of " +
            `${WEBPQC.name} and one of ${PANVA.name}`,
          ]
          : []),
      ]
      : ["- **bundles NOT verified** (`--no-verify`)"]),
    "- sizes in bytes (min / gzip -9 / brotli -11)" +
    (results.length > 0
      ? `; ratios (${
        OTHERS.map((o) => `vs ${o.name}`).join(", ")
      }) = @webpqc / the other`
      : "") +
    (jose.length > 0
      ? `; JOSE ratios (vs ${PANVA.name}) = ${WEBPQC.name}, ` +
        `${WEBPQC_NATIVE.name} or ${WEBPQC_JOSE.name} / ${PANVA.name}`
      : ""),
    ...(missing.length > 0
      ? [
        `- \`${NONE}\`: not implemented by, or not measured with, ${
          enumerate(missing)
        }${
          meta.verified && webpqcOnly
            ? "; the bundles of an algorithm which only @webpqc implements " +
              "are verified within @webpqc only"
            : ""
        }`,
      ]
      : []),
    ...(jose.length > 0
      ? [
        `- \`${NONE}\` (JOSE): ${WEBPQC_JOSE.name} has no application for a ` +
        "role which signs and verifies nothing",
      ]
      : []),
    `- Node.js ${meta.node}`,
    "",
    "Bundlers:",
    "",
    ...bundlers.map((b) => `- **${b}**: ${meta.bundlers[b]}`),
  ];
  const size = (s: LibResult | undefined, key: "min" | "gzip" | "brotli") =>
    s === undefined ? NONE : fmt(s[key]);
  for (const b of bundlers) {
    lines.push("", `## ${b}`);
    for (
      const format of results.length > 0 ? ["gzip", "brotli"] as const : []
    ) {
      const head = [
        "Algorithm",
        "Role",
        "@webpqc package",
        "@webpqc min",
        `@webpqc ${format}`,
        ...OTHERS.flatMap((o) => [
          `${o.name} min`,
          `${o.name} ${format}`,
          `vs ${o.name}`,
        ]),
      ];
      lines.push(
        "",
        `### ${format}`,
        "",
        `| ${head.join(" | ")} |`,
        `| --- | --- | --- | ${head.slice(3).map(() => "---:").join(" | ")} |`,
      );
      for (const r of results) {
        const s = r.sizes[b]!;
        const a = s["@webpqc"];
        const cells = [
          r.label,
          r.role,
          pkgs(r.packages["@webpqc"]),
          fmt(a.min),
          fmt(a[format]),
          ...OTHERS.flatMap((o) => [
            size(s[o.id], "min"),
            size(s[o.id], format),
            ratio(s, o.id, format),
          ]),
        ];
        lines.push(`| ${cells.join(" | ")} |`);
      }
    }
    for (const format of jose.length > 0 ? ["gzip", "brotli"] as const : []) {
      const compared = JOSE_COMPARED;
      const head = [
        "Algorithm",
        "Role",
        ...JOSE.flatMap((lib) => [`${lib.name} min`, `${lib.name} ${format}`]),
        ...compared.map((lib) => `${lib.name} vs ${PANVA.name}`),
      ];
      lines.push(
        "",
        `### JOSE: ${format}`,
        "",
        `| ${head.join(" | ")} |`,
        `| --- | --- | ${head.slice(2).map(() => "---:").join(" | ")} |`,
      );
      for (const r of jose) {
        const s = r.sizes[b]!;
        const cells = [
          r.label,
          r.role,
          ...JOSE.flatMap((lib) => [
            size(s[lib.id], "min"),
            size(s[lib.id], format),
          ]),
          ...compared.map((lib) => joseRatio(s, lib.id, format)),
        ];
        lines.push(`| ${cells.join(" | ")} |`);
      }
    }
  }
  lines.push("");
  return lines.join("\n");
}
