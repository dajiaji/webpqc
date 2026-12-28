/**
 * The script of the page (public/index.html): shows the results of the
 * probes, and probes the browser which opens the page.
 */

// Resolved to ./probe.js, the bundle which the browsers are probed with (see
// build.ts).
import {
  GROUPS,
  KEYGEN_WATCHED_SINCE,
  NOT_TAKEN,
  runProbe,
  UNSPECIFIED,
} from "./runner.ts";
import type { BundleData, BundleRow, Sizes } from "./bundle.ts";
import type {
  PerfData,
  PerfFile,
  PerfRow,
  Speed,
  TraditionalRow,
} from "./perf.ts";
import type { WorkerMessage } from "./probe-worker.ts";
import type {
  Check,
  Feature,
  ProbeResult,
  Source,
  Status,
  WebpqcOperation,
  WebpqcResult,
} from "./probe.ts";

/**
 * Who probed the runtime of a column: the page, for the browser which opens
 * it, or the tool.
 */
type Kind = "you" | "probed";

type Column = [id: string, data: ProbeResult | undefined, kind: Kind];

interface Columns {
  browsers: Column[];
  servers: Column[];
}

/** The tables of the page: one of the browsers and one of the servers. */
type Kinds = keyof Columns;

const KINDS: Kinds[] = ["browsers", "servers"];

interface Row {
  label: string;
  features: string[];
  /** The algorithm of the API which webpqc does not implement. */
  unsupported?: boolean;
}

/**
 * A group of rows. `unspecified`: the algorithms of webpqc which are not in
 * the Web Cryptography API yet, whose names are shown in gray.
 * `unsupported`: the algorithms of the API which webpqc does not implement.
 */
interface Group {
  name: string;
  rows: Row[];
  unspecified?: boolean;
  unsupported?: boolean;
}

type Lang = "en" | "ja";

/**
 * The operations of the performance, in English in both languages.
 */
const PERF_OPS: Record<string, string> = {
  keygen: "key generation",
  encap: "encapsulation",
  decap: "decapsulation",
  "import+encap": "import + encapsulation",
  "import+decap": "import + decapsulation",
  sign: "signing",
  verify: "verification",
  "import+sign": "import + signing",
  "import+verify": "import + verification",
};

/**
 * The texts of the tables. The rest of the page is in index.html. The
 * statuses are in English in both languages, as the title is.
 */
const TEXT = {
  en: {
    yes: "✓ yes",
    partial: "◐ partial",
    no: "✕ no",
    thisBrowser: "this browser",
    yourBrowser: "Your browser",
    probing: "probing…",
    check: "check",
    withFlag: "with a flag",
    probeDate: "The date of the probe",
    packages: "Packages",
    source: "Source",
    sourceTitle:
      "The revision of the repository whose sources were probed: they may be later than the releases of these versions",
    probedRuntimes: "Runtimes",
    sourceNotRecorded: "not recorded: probed by an earlier build",
    feature: "Feature",
    algorithm: "Algorithm",
    on: (feature: string, runtime: string, flags: string | undefined) =>
      `${feature} on ${runtime}${flags ? ` with ${flags}` : ""}`,
    supports: (value: boolean, feature: string) =>
      `! SubtleCrypto.supports() says ${value} for ${feature}.`,
    checkNotRun: "not run: it needs the result of a check which failed",
    operations: {
      keygen: "key generation",
      encap: "encapsulation",
      decap: "decapsulation",
      sign: "signing",
      verify: "verification",
      "sign-context": "signing with a context",
      "verify-context": "verification with a context",
    } as Record<string, string>,
    opNotInApi: "not in the Web Cryptography API",
    opNotWatched: "not watched",
    opKeygenEarlier:
      "probed by an earlier version of the probe, which did not watch key generation",
    byComponents: "components",
    opComponents: (done: Record<string, boolean>) =>
      "components: " +
      Object.entries(done).map(([name, native]) =>
        `${name} by ${native ? "Web Crypto" : "TypeScript"}`
      ).join(", "),
    opNotCalled: (method: string) => `${method} was not called`,
    opNotTaken: "webpqc did not take its result",
    opNotRun: "not run",
    opNotRunWhy: "an operation before it failed",
    opUnknown: "crypto.subtle cannot be watched on this runtime",
    opEarlier: "No operations: probed by an earlier version of the probe.",
    notRun: "not run",
    notRunTitle: "Not run: signing with it takes long in TypeScript",
    notInSpec: "—",
    notInSpecTitle: "Not in the Web Cryptography API yet",
    unsupported: "✕ not supported",
    unsupportedTitle: "webpqc does not implement it",
    failed: "failed",
    native: "native",
    partlyNative: "partly native",
    supported: "✓ supported",
    supportedNative: "Supported (all via Web Crypto)",
    supportedPartly: "Supported (partly via Web Crypto)",
    supportedTs: "Supported (via the TypeScript implementation)",
    works: "works",
    groups: {} as Record<string, string>,
    parameterSet: "Parameter set",
    operation: "Operation",
    wasm: "liboqs (WASM)",
    nativeOnly: "native-only",
    withFallback: "with TS fallback",
    apiCost: (api: number, raw: number) =>
      `${api.toLocaleString("en-US")} bytes more than an application ` +
      `which calls the Web Cryptography API without a library (${
        raw.toLocaleString("en-US")
      } bytes)`,
    unverified: "Measured only: Node.js, which checks the bundles, does " +
      "not have the algorithm in its Web Cryptography API",
    bytes: "bytes",
    roles: {
      keygen: "key generation",
      encap: "encapsulation",
      decap: "decapsulation",
      sign: "signing",
      verify: "verification",
    } as Record<string, string>,
    notInWasm: "Not compared: liboqs implements an earlier version of HQC",
    noHybridInWasm: "Not compared: liboqs has no hybrid KEM",
    notInApi: "Not in the Web Cryptography API",
    notInResults: "Not measured in these results",
    noBundle:
      "No sizes: the bundle size benchmark has not been run for this page.",
    opsPerSec: "ops/s",
    nativeVsWasm: "native-only / WASM",
    tsVsWasm: "TS / WASM",
    speedTitle: (s: Speed) =>
      `${s.mean.toPrecision(3)} ms per operation` +
      (s.rme === null ? "" : `, ±${s.rme.toFixed(1)}%`),
    notDelegated: "Not measured: the Web Cryptography API of this runtime " +
      "did not do it in this run",
    noPerf:
      "No performance: the performance benchmark has not been run for this page.",
    messageSize: "Message size",
    faster: "faster",
    nativeFaster: "native",
    tsFaster: "TS",
    fasterTitle: (winner: "native" | "ts", times: string, margins: string) =>
      (winner === "native"
        ? `native-only is ${times} times as fast as the TypeScript implementation`
        : `The TypeScript implementation is ${times} times as fast as native-only`) +
      ` (${margins})`,
    about: "≈",
    aboutTitle: (ratio: string, margins: string) =>
      "As fast as each other: their margins of error overlap; " +
      `native-only / TS = ${ratio}× (${margins})`,
    fasterUnknown: "?",
    fasterUnknownTitle: (ratio: string) =>
      "Not known which is faster: a single sample has no margin of error; " +
      `native-only / TS = ${ratio}×`,
    margins: (native: string, ts: string) =>
      `native-only ±${native}%, TS ±${ts}%`,
    notCompared: "Not measured for both of them in this run",
    noByMessage: "No comparison: the performance benchmark has not been " +
      "run by message size for this page.",
    traditional: "Traditional",
    baseline: "baseline",
    publicKey: "Public key",
    signatureOrCiphertext: "Signature / ciphertext",
    asBase64url: "as base64url",
    characters: "characters",
    vsTraditional: "vs traditional",
    sizeTitle: (times: string, name: string) =>
      `${times} the size of that of ${name}`,
    overCookie: "More than the 4,096 bytes which a browser allows a cookie",
    time: "time",
    nativeVsTraditional: "native-only / traditional",
    tsVsTraditional: "TS / traditional",
    timeTitle: (times: string, name: string, margins: string | undefined) =>
      `${times} the time of ${name}` +
      (margins === undefined ? "" : ` (${margins})`),
    vsMargins: (pq: string, traditional: string) =>
      `±${pq}%, traditional ±${traditional}%`,
    notInRuntime: (name: string) =>
      `Not measured: the Web Cryptography API of this runtime did not do ${name} in this run`,
    noTraditional: "No comparison: the performance benchmark which was run " +
      "for this page did not measure the traditional algorithms.",
    noPostQuantum: "No results: the performance benchmark which was run " +
      "for this page measured none of the post-quantum algorithms of this " +
      "table.",
  },
  ja: {
    yes: "✓ yes",
    partial: "◐ partial",
    no: "✕ no",
    thisBrowser: "このブラウザ",
    yourBrowser: "このブラウザ",
    probing: "調査中…",
    check: "check",
    withFlag: "フラグ付き",
    probeDate: "調査日",
    packages: "パッケージ",
    source: "ソース",
    sourceTitle:
      "調査したソースのリポジトリのリビジョン: これらのバージョンのリリースより後の変更を含むことがあります",
    probedRuntimes: "ランタイム",
    sourceNotRecorded: "記録なし: 以前のビルドによる調査のため",
    feature: "機能",
    algorithm: "アルゴリズム",
    on: (feature: string, runtime: string, flags: string | undefined) =>
      `${runtime}${flags ? `（${flags}）` : ""} での ${feature}`,
    supports: (value: boolean, feature: string) =>
      `! SubtleCrypto.supports() は ${feature} に ${value} を返しました。`,
    checkNotRun: "未実行: 失敗したチェックの結果が必要なため",
    operations: {
      keygen: "鍵生成",
      encap: "カプセル化",
      decap: "脱カプセル化",
      sign: "署名",
      verify: "検証",
      "sign-context": "コンテキスト付きの署名",
      "verify-context": "コンテキスト付きの検証",
    } as Record<string, string>,
    opNotInApi: "Web Cryptography API にありません",
    opNotWatched: "未監視",
    opKeygenEarlier: "鍵生成を監視しない以前のバージョンの調査による結果です",
    byComponents: "コンポーネント",
    opComponents: (done: Record<string, boolean>) =>
      "コンポーネント: " +
      Object.entries(done).map(([name, native]) =>
        `${name} は ${native ? "Web Crypto" : "TypeScript"}`
      ).join("、"),
    opNotCalled: (method: string) => `${method} は呼ばれませんでした`,
    opNotTaken: "webpqc が結果を採用しませんでした",
    opNotRun: "not run",
    opNotRunWhy: "前の操作が失敗したため",
    opUnknown: "このランタイムでは crypto.subtle を監視できません",
    opEarlier: "操作の記録なし: 以前のバージョンの調査による結果です。",
    notRun: "not run",
    notRunTitle: "未実行: TypeScript での署名に時間がかかるため",
    notInSpec: "—",
    notInSpecTitle: "Web Cryptography API にはまだありません",
    unsupported: "✕ not supported",
    unsupportedTitle: "webpqc は実装していません",
    failed: "failed",
    native: "native",
    partlyNative: "partly native",
    supported: "✓ supported",
    supportedNative: "サポート (全て Web Crypto 利用)",
    supportedPartly: "サポート (一部 Web Crypto 利用)",
    supportedTs: "サポート (TypeScript 実装利用)",
    works: "works",
    groups: {
      "Hybrid KEMs": "ハイブリッド KEM",
      "Methods": "メソッド",
      "Digital signatures": "デジタル署名",
      "Key encapsulation and key agreement": "鍵カプセル化・鍵共有",
    } as Record<string, string>,
    parameterSet: "パラメータセット",
    operation: "操作",
    wasm: "liboqs (WASM)",
    nativeOnly: "native-only",
    withFallback: "TS フォールバック付き",
    apiCost: (api: number, raw: number) =>
      `ライブラリなしで Web Cryptography API を呼ぶアプリケーション（${
        raw.toLocaleString("en-US")
      } bytes）より ${api.toLocaleString("en-US")} bytes 多い`,
    unverified:
      "測定のみ: バンドルを検証する Node.js の Web Cryptography API にこのアルゴリズムがないため",
    bytes: "bytes",
    roles: {
      keygen: "鍵生成",
      encap: "カプセル化",
      decap: "脱カプセル化",
      sign: "署名",
      verify: "検証",
    } as Record<string, string>,
    notInWasm: "比較なし: liboqs が実装しているのは HQC の以前の版のため",
    noHybridInWasm: "比較なし: liboqs にハイブリッド KEM がないため",
    notInApi: "Web Cryptography API にありません",
    notInResults: "この結果では未測定",
    noBundle:
      "サイズなし: このページのためにバンドルサイズのベンチマークが実行されていません。",
    opsPerSec: "ops/s",
    nativeVsWasm: "native-only / WASM",
    tsVsWasm: "TS / WASM",
    speedTitle: (s: Speed) =>
      `1 回あたり ${s.mean.toPrecision(3)} ms` +
      (s.rme === null ? "" : `、±${s.rme.toFixed(1)}%`),
    notDelegated:
      "測定なし: この実行ではこのランタイムの Web Cryptography API が処理しませんでした",
    noPerf:
      "測定なし: このページのためにパフォーマンスのベンチマークが実行されていません。",
    messageSize: "メッセージサイズ",
    faster: "速い方",
    nativeFaster: "native",
    tsFaster: "TS",
    fasterTitle: (winner: "native" | "ts", times: string, margins: string) =>
      (winner === "native"
        ? `native-only は TypeScript 実装の ${times} 倍の速さ`
        : `TypeScript 実装は native-only の ${times} 倍の速さ`) +
      `（${margins}）`,
    about: "≈",
    aboutTitle: (ratio: string, margins: string) =>
      `同等: 両者の誤差の範囲が重なっています。native-only / TS = ${ratio}×（${margins}）`,
    fasterUnknown: "?",
    fasterUnknownTitle: (ratio: string) =>
      "どちらが速いか判定できません: サンプルが 1 つで誤差を推定できないため。" +
      `native-only / TS = ${ratio}×`,
    margins: (native: string, ts: string) =>
      `native-only ±${native}%、TS ±${ts}%`,
    notCompared: "この実行では両方の測定がありません",
    noByMessage:
      "比較なし: このページのためにメッセージサイズ別のベンチマークが実行されていません。",
    traditional: "従来方式",
    baseline: "基準",
    publicKey: "公開鍵",
    signatureOrCiphertext: "署名 / 暗号文",
    asBase64url: "base64url 表現",
    characters: "文字",
    vsTraditional: "従来方式比",
    sizeTitle: (times: string, name: string) => `${name} の ${times} のサイズ`,
    overCookie: "ブラウザが Cookie 1 つに許す 4,096 バイトを超えます",
    time: "時間",
    nativeVsTraditional: "native-only / 従来方式",
    tsVsTraditional: "TS / 従来方式",
    timeTitle: (times: string, name: string, margins: string | undefined) =>
      `${name} の ${times} の時間` +
      (margins === undefined ? "" : `（${margins}）`),
    vsMargins: (pq: string, traditional: string) =>
      `±${pq}%、従来方式 ±${traditional}%`,
    notInRuntime: (name: string) =>
      `測定なし: この実行ではこのランタイムの Web Cryptography API が ${name} を処理しませんでした`,
    noTraditional:
      "比較なし: このページのために実行されたパフォーマンスのベンチマークは従来方式を測定していません。",
    noPostQuantum:
      "結果なし: このページのために実行されたパフォーマンスのベンチマークは、この表の耐量子暗号を測定していません。",
  },
};

/** The language of the page, which the script in index.html sets. */
function lang(): Lang {
  return document.documentElement.dataset.lang === "ja" ? "ja" : "en";
}

function t(): typeof TEXT.en {
  return TEXT[lang()];
}
// A browser before the build of its engine which Playwright installs.
const BROWSER_IDS = [
  "you",
  "chrome",
  "edge",
  "chromium",
  "firefox",
  "safari",
  "webkit",
  "servo",
  "ladybird",
];
const SERVER_ORDER = [
  "node",
  "electron",
  "deno",
  "bun",
  "workerd",
  "fastly",
  "llrt",
];
const UNSPECIFIED_GROUPS: Group[] = UNSPECIFIED.map((group) => ({
  name: group.name,
  rows: group.features.map((f) => ({ label: f, features: [f] })),
  unspecified: true,
}));
const WEBPQC: Group[] = [
  ...GROUPS.filter((group) =>
    ["ML-KEM", "ML-DSA", "SLH-DSA", "Hybrid KEMs"].includes(group.name)
  ).map((group) => ({
    name: group.name,
    rows: group.features.map((f) => ({ label: f, features: [f] })),
  })),
  ...UNSPECIFIED_GROUPS,
];
// Those which are not in the API yet before the methods.
const ROWS: Group[] = GROUPS.map((group): Group => ({
  name: group.name,
  rows: group.features.map((f) => ({ label: f, features: [f] })),
}));
ROWS.splice(ROWS.length - 1, 0, ...UNSPECIFIED_GROUPS);

function el(
  tag: string,
  attrs: Record<string, string | undefined> = {},
  ...children: (Node | string | undefined)[]
): HTMLElement {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined) continue;
    if (k === "class") node.className = v;
    else node.setAttribute(k, v);
  }
  node.append(...children.filter((c) => c !== undefined));
  return node;
}

/** The repository, whose revisions the results name. */
const REPO = "https://github.com/dajiaji/webpqc";

/** The pages of the packages on npm. */
const NPM = "https://www.npmjs.com/package";

/**
 * The page of a revision. None for one which is not a commit: of sources
 * with changes which were not committed (`-dirty`), or `unknown`.
 */
function revisionHref(revision: string): string | undefined {
  return /^[0-9a-f]{7,40}$/.test(revision)
    ? `${REPO}/commit/${revision}`
    : undefined;
}

function revisionLink(revision: string): HTMLElement {
  const href = revisionHref(revision);
  const code = el("code", {}, revision);
  return href === undefined ? code : el("a", { href }, code);
}

/** Makes the links of `selector` those to the revision, where it has a page. */
function linkRevision(
  selector: string,
  revision: string,
  root: ParentNode = document,
): void {
  const href = revisionHref(revision);
  for (const node of root.querySelectorAll(selector)) {
    if (href === undefined) node.removeAttribute("href");
    else node.setAttribute("href", href);
  }
}

function byId(id: string): HTMLElement {
  const node = document.getElementById(id);
  if (node === null) throw new Error(`#${id} is missing.`);
  return node;
}

async function load<T>(path: string): Promise<T | undefined> {
  try {
    const res = await fetch(path);
    return res.ok ? await res.json() as T : undefined;
  } catch {
    return undefined;
  }
}

function browserName(ua = ""): string {
  // Servo and Ladybird also name Firefox and Chrome.
  const own = /(Servo|Ladybird)\/([\d.]+)/.exec(ua);
  if (own) return `${own[1]} ${own[2]}`;
  const m = /(Firefox|Edg|OPR|Chrome|Version)\/(\d+)/.exec(
    ua.replace(/Chrome\/(\d+)(?=.*(Edg|OPR)\/)/, ""),
  );
  if (!m) return t().thisBrowser;
  const names: Record<string, string> = {
    Edg: "Edge",
    OPR: "Opera",
    Version: "Safari",
  };
  return `${names[m[1]] ?? m[1]} ${m[2]}`;
}

/** The columns, in the order in which they are shown. */
function columns(
  probed: Record<string, ProbeResult>,
  you: ProbeResult | undefined,
): Columns {
  const browsers: Column[] = [["you", you, "you"]];
  for (const id of BROWSER_IDS) {
    if (probed[id]) browsers.push([id, probed[id], "probed"]);
  }
  const ids = Object.keys(probed).filter((id) => !BROWSER_IDS.includes(id));
  const rank = (id: string) => {
    const i = SERVER_ORDER.indexOf(id.split("-")[0]);
    return i < 0 ? SERVER_ORDER.length : i;
  };
  // The latest version of a runtime first.
  ids.sort((a, b) =>
    rank(a) - rank(b) || b.localeCompare(a, undefined, { numeric: true })
  );
  // workerd before workerd-flag.
  const flag = ids.indexOf("workerd-flag");
  const plain = ids.indexOf("workerd");
  if (flag >= 0 && plain > flag) {
    [ids[flag], ids[plain]] = [ids[plain], ids[flag]];
  }
  return {
    browsers,
    servers: ids.map((id): Column => [id, probed[id], "probed"]),
  };
}

function classesOf(index: number, kind: Kind): string {
  return [index === 0 ? "first" : "", kind === "you" ? "you" : ""].join(" ")
    .trim();
}

/**
 * What updates the column of the browser which opens the page, once it has
 * been probed. Only that column is updated, so that the selection and the
 * focus in the rest of the tables are kept.
 */
const onYou: (() => void)[] = [];

/**
 * Whether this browser is probed: not until the check button is pressed, as
 * the probe takes the processor for a while.
 */
let youState: "idle" | "probing" | "done" = "idle";

/** Probes this browser: set below, as it needs the columns. */
let checkYou: () => void = () => {};

function headerCell(column: Column, index: number): HTMLElement {
  const [id, data, kind] = column;
  const r = data?.runtime;
  let name = r?.name ?? id;
  let sub = r?.version ?? "";
  if (kind === "you") {
    name = t().yourBrowser;
    sub = browserName(r?.userAgent ?? navigator.userAgent);
  }
  const small = el("small", {}, sub);
  // Still there, disabled, once checked: the header keeps its height.
  if (kind === "you") {
    const button = el(
      "button",
      { type: "button", class: "check" },
      youState === "probing" ? t().probing : t().check,
    );
    if (youState !== "idle") button.setAttribute("disabled", "");
    button.addEventListener("click", () => checkYou());
    small.append(button);
  }
  if (r?.flags) {
    small.append(
      el("br"),
      el("span", { title: r.flags.join(", ") }, t().withFlag),
    );
  }
  // Each runtime has its own date: a run can probe only some of them.
  if (kind === "probed" && data) {
    small.append(
      el("br"),
      el(
        "span",
        { class: "nowrap", title: t().probeDate },
        data.probedAt.slice(0, 10),
      ),
    );
  }
  return el(
    "th",
    { scope: "col", class: classesOf(index, kind) },
    name,
    small,
  );
}

function header(table: HTMLElement, list: Column[], first: string): void {
  const names = el("tr", {}, el("th", { scope: "col" }, first));
  list.forEach((column, i) => {
    let th = headerCell(column, i);
    names.append(th);
    if (column[2] === "you") {
      onYou.push(() => {
        const next = headerCell(column, i);
        th.replaceWith(next);
        th = next;
      });
    }
  });
  table.append(el("thead", {}, names));
}

/** The status of the features of a row, on a runtime. */
function status(column: Column, features: string[]): Status | undefined {
  const data = column[1];
  if (!data) return undefined;
  const values = features.map((f): Status => data.features[f]?.native ?? "no");
  if (values.every((v) => v === "yes")) return "yes";
  if (values.every((v) => v === "no")) return "no";
  return "partial";
}

/**
 * Marks the cell which the details are of, and returns their title. Each
 * table has its own details: only the cells of this one are unmarked.
 */
function selectCell(row: Row, column: Column, button: HTMLElement): string {
  const table = button.closest("table") ?? document;
  for (const b of table.querySelectorAll("td [aria-pressed=true]")) {
    b.setAttribute("aria-pressed", "false");
  }
  button.setAttribute("aria-pressed", "true");
  const [, data, kind] = column;
  const r = data?.runtime;
  const name = kind === "you"
    ? browserName(r?.userAgent)
    : `${r?.name} ${r?.version}`.trim();
  return t().on(row.label, name, r?.flags?.join(", "));
}

/** A check: passed, failed, or not run (see Check). */
function checkItem(name: string, result: Check): HTMLElement {
  const note = typeof result === "string"
    ? result
    : result === null
    ? t().checkNotRun
    : undefined;
  return el(
    "li",
    { class: result === null ? "skipped" : undefined },
    `${result === true ? "✓" : result === null ? "–" : "✕"} ${name}`,
    note === undefined
      ? undefined
      : el("span", { class: "error" }, ` — ${note}`),
  );
}

function showDetail(
  row: Row,
  column: Column,
  button: HTMLElement,
  detail: HTMLElement,
): void {
  const title = selectCell(row, column, button);
  const data = column[1];
  if (!data) return;
  const list = el("ul");
  for (const f of row.features) {
    const feature: Feature | undefined = data.features[f];
    for (const [check, result] of Object.entries(feature?.checks ?? {})) {
      const prefix = row.features.length > 1 ? `${f}: ` : "";
      list.append(checkItem(`${prefix}${check}`, result));
    }
    if (
      feature?.supports !== undefined &&
      feature.supports !== (feature.native !== "no")
    ) {
      list.append(
        el(
          "li",
          {},
          t().supports(feature.supports, f),
        ),
      );
    }
  }
  detail.replaceChildren(el("h3", {}, title), list);
}

/**
 * An operation of webpqc: what did it, and why, if that is not the method
 * which webpqc can delegate it to. `version` is the one of the probe.
 */
function operationItem(
  name: string,
  o: WebpqcOperation,
  version = KEYGEN_WATCHED_SINCE,
): HTMLElement {
  const method = o.method === undefined
    ? undefined
    : `crypto.subtle.${o.method}()`;
  let cell: [kind: string, text: string];
  let note: string | undefined;
  if (
    name === "keygen" && method === undefined && o.by === "typescript" &&
    version < KEYGEN_WATCHED_SINCE
  ) {
    // An earlier probe did not watch key generation, which it recorded as
    // done by webpqc if it did not fail.
    cell = ["unknown", t().opNotWatched];
    note = t().opKeygenEarlier;
  } else if (o.by === "native") {
    cell = ["yes", t().native];
    note = method;
  } else if (o.by === "typescript" || o.by === "components") {
    cell = o.by === "typescript"
      ? ["ts", "TypeScript"]
      : ["partial", t().byComponents];
    note = method === undefined
      ? t().opNotInApi
      : o.note === undefined
      ? t().opNotCalled(method)
      : `${method}: ${o.note === NOT_TAKEN ? t().opNotTaken : o.note}`;
    if (o.components !== undefined) {
      note += ` (${t().opComponents(o.components)})`;
    }
  } else if (o.by === "failed") {
    cell = ["fail", t().failed];
    note = o.note;
  } else if (o.by === "not-run") {
    cell = ["unknown", t().opNotRun];
    note = t().opNotRunWhy;
  } else {
    cell = ["unknown", t().works];
    note = t().opUnknown;
  }
  return el(
    "li",
    {},
    el("span", { class: `cell ${cell[0]}` }, cell[1]),
    ` ${t().operations[name] ?? name}`,
    note === undefined
      ? undefined
      : el("span", { class: "error" }, ` — ${note}`),
  );
}

function showWebpqcDetail(
  row: Row,
  column: Column,
  button: HTMLElement,
  detail: HTMLElement,
): void {
  const title = selectCell(row, column, button);
  const r = column[1]?.webpqc[row.label];
  if (r === undefined) return;
  const list = el("ul", { class: "operations" });
  if (r.notRun) {
    list.append(el("li", {}, t().notRunTitle));
  } else if (r.operations !== undefined) {
    for (const [name, o] of Object.entries(r.operations)) {
      list.append(operationItem(name, o, column[1]?.probeVersion));
    }
  } else {
    // A result of a probe before the operations.
    if (r.error !== undefined) {
      list.append(operationItem("", { by: "failed", note: r.error }));
    }
    for (const [method, used] of Object.entries(r.delegated ?? {})) {
      list.append(
        el(
          "li",
          {},
          used
            ? el("span", { class: "cell yes" }, t().native)
            : el("span", { class: "cell ts" }, "TypeScript"),
          ` crypto.subtle.${method}()`,
        ),
      );
    }
    list.append(el("li", { class: "error" }, t().opEarlier));
  }
  detail.replaceChildren(el("h3", {}, title), list);
}

function groupRow(
  name: string,
  width: number,
  unspecified = false,
): HTMLElement {
  return el(
    "tr",
    { class: unspecified ? "group unspecified" : "group" },
    el(
      "th",
      { colspan: String(width), scope: "colgroup" },
      // The cell spans the table, so its label, not the cell, stays at the
      // left when the table is scrolled sideways.
      el(
        "span",
        { class: "label" },
        t().groups[name] ?? name,
        unspecified ? el("small", {}, ` — ${t().notInSpecTitle}`) : undefined,
      ),
    ),
  );
}

/** The header of a row, in gray for an algorithm which is not in the API. */
function rowHeader(row: Row, group: Group): HTMLElement {
  return el(
    "th",
    {
      scope: "row",
      class: group.unspecified ? "unspecified" : undefined,
      title: group.unspecified ? t().notInSpecTitle : undefined,
    },
    row.label,
  );
}

/** The content of a cell of the table of the native support. */
function nativeCell(
  row: Row,
  column: Column,
  detail: HTMLElement,
): HTMLElement {
  const value = status(column, row.features);
  if (value === undefined) {
    return el("span", { class: "cell unknown" }, "…");
  }
  const button = el(
    "button",
    { type: "button", "aria-pressed": "false" },
    el("span", { class: `cell ${value}` }, t()[value]),
  );
  button.addEventListener(
    "click",
    () => showDetail(row, column, button, detail),
  );
  return button;
}

function renderNative(kind: Kinds, list: Column[]): void {
  const table = byId(`native-${kind}`);
  const detail = byId(`detail-${kind}`);
  table.replaceChildren();
  header(table, list, t().feature);
  const body = el("tbody");
  const width = 1 + list.length;
  for (const group of ROWS) {
    body.append(groupRow(group.name, width, group.unspecified));
    for (const row of group.rows) {
      const tr = el("tr", {}, rowHeader(row, group));
      list.forEach((column, i) => {
        // Not asked: no specification names it.
        const cell = () =>
          group.unspecified
            ? el("span", {
              class: "cell none",
              title: t().notInSpecTitle,
            }, t().notInSpec)
            : nativeCell(row, column, detail);
        const td = el("td", { class: classesOf(i, column[2]) }, cell());
        if (column[2] === "you") {
          onYou.push(() => td.replaceChildren(cell()));
        }
        tr.append(td);
      });
      body.append(tr);
    }
  }
  table.append(body);
}

/** `version` is the one of the probe. */
function webpqcStatus(
  r: WebpqcResult,
  version = KEYGEN_WATCHED_SINCE,
): HTMLElement {
  // A result of an earlier probe, which did not run every parameter set.
  // Not run, here or by an earlier probe: the reason is shown.
  if (r.notRun) {
    return el("span", {
      class: "cell unknown",
      title: t().notRunTitle,
    }, t().notRun);
  }
  if (typeof r.works !== "boolean") {
    return el("span", { class: "cell unknown" }, "?");
  }
  if (!r.works) {
    return el("span", { class: "cell fail", title: r.error }, t().failed);
  }
  // Supported, whatever does it: the color and the title tell which.
  // An earlier probe did not watch key generation: it is not known that it
  // was via Web Crypto too.
  if (r.native === true && version >= KEYGEN_WATCHED_SINCE) {
    return el("span", {
      class: "cell yes",
      title: t().supportedNative,
    }, t().supported);
  }
  if (r.native === true || r.native === "partial") {
    return el("span", {
      class: "cell partial",
      title: t().supportedPartly,
    }, t().supported);
  }
  if (r.native === false) {
    return el("span", {
      class: "cell ts",
      title: t().supportedTs,
    }, t().supported);
  }
  return el("span", { class: "cell unknown" }, t().works);
}

/**
 * The content of a cell of the table of webpqc: its status, which shows the
 * operations behind it when it is selected.
 */
function webpqcCell(
  row: Row,
  column: Column,
  r: WebpqcResult,
  detail: HTMLElement,
): HTMLElement {
  const button = el(
    "button",
    { type: "button", "aria-pressed": "false" },
    webpqcStatus(r, column[1]?.probeVersion),
  );
  button.addEventListener(
    "click",
    () => showWebpqcDetail(row, column, button, detail),
  );
  return button;
}

/** Puts the content into a cell: one which is not a button has no padding. */
function fill(td: HTMLElement, content: HTMLElement): void {
  td.classList.toggle("plain", content.tagName !== "BUTTON");
  td.replaceChildren(content);
}

function renderWebpqc(kind: Kinds, list: Column[]): void {
  const table = byId(`webpqc-${kind}`);
  const detail = byId(`webpqc-detail-${kind}`);
  table.replaceChildren();
  header(table, list, t().algorithm);
  const body = el("tbody");
  const width = 1 + list.length;
  for (const group of WEBPQC) {
    body.append(groupRow(group.name, width, group.unspecified));
    for (const row of group.rows) {
      const tr = el("tr", {}, rowHeader(row, group));
      list.forEach((column, i) => {
        const classes = classesOf(i, column[2]);
        const content = () => {
          if (group.unsupported || row.unsupported) {
            return el("span", {
              class: "cell none",
              title: t().unsupportedTitle,
            }, t().unsupported);
          }
          const data = column[1];
          // Not run by a probe before it was added.
          const r = data?.webpqc[row.label];
          return r === undefined
            ? el("span", { class: "cell unknown" }, data ? "?" : "…")
            : webpqcCell(row, column, r, detail);
        };
        const td = el("td", { class: classes });
        fill(td, content());
        if (column[2] === "you") {
          onYou.push(() => fill(td, content()));
        }
        tr.append(td);
      });
      body.append(tr);
    }
  }
  table.append(body);
}

/** The groups of the table of the sizes, by the prefix of the suite. */
const BUNDLE_GROUPS: [prefix: string, name: string][] = [
  ["mlkem", "ML-KEM"],
  ["mldsa", "ML-DSA"],
  ["slhdsa", "SLH-DSA"],
  ["fndsa", "FN-DSA"],
  ["hqc", "HQC"],
];

/**
 * The groups of the table of the performance: with the hybrid KEMs, which
 * the benchmark of the sizes does not measure.
 */
const PERF_GROUPS: [prefix: string, name: string][] = [
  ["mlkem", "ML-KEM"],
  ["hybrid", "Hybrid KEMs"],
  ...BUNDLE_GROUPS.filter(([prefix]) => prefix !== "mlkem"),
];

type Compression = keyof Sizes;

const bytes = (n: number) => n.toLocaleString("en-US");

/**
 * An empty line where a header has no unit, so that the names of the
 * columns are at the same height.
 */
const blankUnit = () => el("small", { "aria-hidden": "true" }, "\u00a0");

function renderBundle(data: BundleData | undefined, by: Compression): void {
  const table = byId("bundle-sizes");
  if (data === undefined) {
    table.replaceChildren(
      el("tbody", {}, el("tr", {}, el("td", { class: "plain" }, t().noBundle))),
    );
    return;
  }
  table.replaceChildren(
    el(
      "thead",
      {},
      el(
        "tr",
        {},
        el("th", { scope: "col" }, t().parameterSet, blankUnit()),
        el(
          "th",
          { scope: "col", class: "first role" },
          t().operation,
          blankUnit(),
        ),
        el(
          "th",
          { scope: "col", class: "num" },
          t().nativeOnly,
          el("small", {}, t().bytes),
        ),
        el(
          "th",
          { scope: "col", class: "num" },
          t().withFallback,
          el("small", {}, t().bytes),
        ),
        el(
          "th",
          { scope: "col", class: "num first" },
          t().wasm,
          el("small", {}, t().bytes),
        ),
        el(
          "th",
          { scope: "col", class: "num first" },
          t().nativeVsWasm,
          blankUnit(),
        ),
        el("th", { scope: "col", class: "num" }, t().tsVsWasm, blankUnit()),
      ),
    ),
  );
  const body = el("tbody");
  for (const [prefix, name] of BUNDLE_GROUPS) {
    const rows = data.rows.filter((r) => r.id.startsWith(prefix));
    if (rows.length === 0) continue;
    body.append(groupRow(name, 7));
    // The rows of a parameter set, in the order of the benchmark.
    const sets = new Map<string, BundleRow[]>();
    for (const row of rows) {
      sets.set(row.label, [...(sets.get(row.label) ?? []), row]);
    }
    for (const [label, list] of sets) {
      list.forEach((row, i) => {
        const tr = el("tr", { class: i === 0 ? "set" : undefined });
        if (i === 0) {
          tr.append(
            el(
              "th",
              { scope: "rowgroup", rowspan: String(list.length) },
              label,
            ),
          );
        }
        const webpqc = row.webpqc[by];
        const wasm = row.wasm?.[by];
        const nativeOnly = row.nativeOnly?.[by];
        // The application without a library, which tells what of the
        // native-only one is the API of webpqc.
        const raw = row.native?.[by];
        // FN-DSA and HQC are not in the API. The others are measured, but
        // not in the results of an earlier benchmark.
        const notNative = prefix === "fndsa" || prefix === "hqc"
          ? t().notInApi
          : t().notInResults;
        const none = (title: string, first = false) =>
          el("td", { class: `num muted${first ? " first" : ""}`, title }, "—");
        const nativeTitle = nativeOnly === undefined
          ? undefined
          : row.nativeOnlyUnverified
          ? t().unverified
          : raw === undefined
          ? undefined
          : t().apiCost(nativeOnly - raw, raw);
        tr.append(
          el("td", { class: "first role" }, t().roles[row.role] ?? row.role),
          nativeOnly === undefined ? none(notNative) : el(
            "td",
            { class: "num", title: nativeTitle },
            bytes(nativeOnly),
            row.nativeOnlyUnverified ? "*" : "",
          ),
          el("td", { class: "num strong" }, bytes(webpqc)),
          wasm === undefined
            ? none(t().notInWasm, true)
            : el("td", { class: "num first" }, bytes(wasm)),
          wasm === undefined
            ? none(t().notInWasm, true)
            : nativeOnly === undefined
            ? none(notNative, true)
            : el(
              "td",
              { class: "num first" },
              `${(nativeOnly / wasm).toFixed(2)}×`,
            ),
          wasm === undefined
            ? none(t().notInWasm)
            : el("td", { class: "num" }, `${(webpqc / wasm).toFixed(2)}×`),
        );
        body.append(tr);
      });
    }
  }
  table.append(body);
}

// The sizes and the performance are loaded on their own, so that the tables
// of the other tabs do not wait for them. Undefined until they are loaded,
// and after it if there are none.
let bundleData: BundleData | undefined;
let bundleLoaded = false;
let compression: Compression = "gzip";
const switches = [
  ...document.querySelectorAll<HTMLButtonElement>("[data-compression]"),
];
function renderBundleTab(): void {
  for (const button of switches) {
    button.setAttribute(
      "aria-pressed",
      String(button.dataset.compression === compression),
    );
  }
  if (bundleLoaded) renderBundle(bundleData, compression);
  else byId("bundle-sizes").replaceChildren();
  // What is said of the results, which there may not be.
  for (const node of document.querySelectorAll<HTMLElement>("[data-bundle]")) {
    node.hidden = bundleData === undefined;
  }
  // esbuild, and its options if the benchmark gave them after it.
  const [, bundler, bundlerOptions] =
    /^(\S+) \((.*)\)$/.exec(bundleData?.bundler ?? "") ?? [];
  const fields: Record<string, string | undefined> = {
    // The date and Node.js are not in the results of an earlier benchmark.
    measuredAt: bundleData?.measuredAt,
    revision: bundleData?.revision,
    bundler: bundler ?? bundleData?.bundler,
    bundlerOptions,
    node: bundleData?.node,
    liboqsVersion: bundleData?.liboqsVersion,
  };
  for (
    const node of document.querySelectorAll<HTMLElement>("[data-bundle-if]")
  ) {
    node.hidden = fields[node.dataset.bundleIf ?? ""] === undefined;
  }
  for (
    const node of document.querySelectorAll<HTMLElement>(
      "[data-bundle-verified]",
    )
  ) {
    node.hidden = bundleData === undefined ||
      String(bundleData.verified) !== node.dataset.bundleVerified;
  }
  if (bundleData === undefined) return;
  for (
    const node of document.querySelectorAll<HTMLElement>("[data-bundle-field]")
  ) {
    node.textContent = fields[node.dataset.bundleField ?? ""] ?? "";
  }
  linkRevision("a[data-bundle-revision]", bundleData.revision);
}
for (const button of switches) {
  button.addEventListener("click", () => {
    compression = button.dataset.compression as Compression;
    renderBundleTab();
  });
}
renderBundleTab();
void load<BundleData>("./bundle.json").then((data) => {
  bundleData = data;
  bundleLoaded = true;
  renderBundleTab();
});

/** Operations per second: three significant digits below 100. */
function opsPerSec(hz: number): string {
  return hz >= 100 ? Math.round(hz).toLocaleString("en-US") : hz.toPrecision(3);
}

function renderPerf(data: PerfData | undefined): void {
  const table = byId("perf-speeds");
  // Results of the benchmark with a filter may have none of the algorithms
  // of the table: those of the traditional algorithms alone.
  const shown = data?.rows.some((r) =>
    PERF_GROUPS.some(([prefix]) => r.id.startsWith(prefix))
  );
  if (data === undefined || !shown) {
    const why = data === undefined ? t().noPerf : t().noPostQuantum;
    table.replaceChildren(
      el("tbody", {}, el("tr", {}, el("td", { class: "plain" }, why))),
    );
    return;
  }
  const head = (text: string, cls?: string, unit?: string) =>
    el(
      "th",
      { scope: "col", class: cls },
      text,
      unit === undefined ? blankUnit() : el("small", {}, unit),
    );
  table.replaceChildren(
    el(
      "thead",
      {},
      el(
        "tr",
        {},
        head(t().parameterSet),
        head(t().operation, "first role"),
        head(t().nativeOnly, "num", t().opsPerSec),
        head(t().withFallback, "num", t().opsPerSec),
        head(t().wasm, "num first", t().opsPerSec),
        head(t().nativeVsWasm, "num first"),
        head(t().tsVsWasm, "num"),
      ),
    ),
  );
  const speed = (s: Speed, cls: string) =>
    el("td", { class: cls, title: t().speedTitle(s) }, opsPerSec(s.hz));
  const ratio = (a: Speed, b: Speed, cls = "num") =>
    el("td", { class: cls }, `${(a.hz / b.hz).toFixed(2)}×`);
  const none = (title: string, first = false) =>
    el("td", { class: `num muted${first ? " first" : ""}`, title }, "—");
  const body = el("tbody");
  for (const [prefix, name] of PERF_GROUPS) {
    const rows = data.rows.filter((r) => r.id.startsWith(prefix));
    if (rows.length === 0) continue;
    body.append(groupRow(name, 7));
    // Why there is no number of liboqs: it has neither HQC as webpqc does
    // nor a hybrid KEM.
    const notInWasm = prefix === "hybrid"
      ? t().noHybridInWasm
      : t().notInWasm;
    const sets = new Map<string, PerfRow[]>();
    for (const row of rows) {
      sets.set(row.label, [...(sets.get(row.label) ?? []), row]);
    }
    for (const [label, list] of sets) {
      list.forEach((row, i) => {
        const tr = el("tr");
        if (i === 0) {
          tr.append(
            el(
              "th",
              { scope: "rowgroup", rowspan: String(list.length) },
              label,
            ),
          );
        }
        // Why there is no native number: the API has neither FN-DSA nor
        // HQC, and not every runtime has what it has. An earlier benchmark
        // did not measure the native key generation.
        const notNative = prefix === "fndsa" || prefix === "hqc"
          ? t().notInApi
          : t().notDelegated;
        tr.append(
          el(
            "td",
            { class: "first role" },
            PERF_OPS[row.op] ?? row.op,
          ),
          row.native === undefined ? none(notNative) : speed(row.native, "num"),
          speed(row.ts, "num strong"),
          row.wasm === undefined
            ? none(notInWasm, true)
            : speed(row.wasm, "num first"),
          row.wasm === undefined
            ? none(notInWasm, true)
            : row.native === undefined
            ? none(notNative, true)
            : ratio(row.native, row.wasm, "num first"),
          row.wasm === undefined
            ? none(notInWasm)
            : ratio(row.ts, row.wasm),
        );
        body.append(tr);
      });
    }
  }
  table.append(body);
}

/** A length of the message: `10 B`, `1 kB`, `1 MB`. */
function messageSize(length: number): string {
  for (const [unit, size] of [["MB", 1e6], ["kB", 1e3]] as const) {
    if (length >= size && length % size === 0) return `${length / size} ${unit}`;
  }
  return `${bytes(length)} B`;
}

/**
 * The confidence interval of the mean time of an operation, which the margin
 * of error is of: undefined for a single sample, which has no margin.
 */
function meanInterval(s: Speed): [low: number, high: number] | undefined {
  if (s.rme === null) return undefined;
  const margin = s.mean * s.rme / 100;
  return [s.mean - margin, s.mean + margin];
}

/**
 * Which of the two is faster: the one whose mean time is below that of the
 * other with the margins of error of both, so that it is the same whichever
 * of them is named first. `same` if the intervals overlap, and `unknown` if
 * one of them has no margin of error.
 */
function fasterOf(
  native: Speed,
  ts: Speed,
): "native" | "ts" | "same" | "unknown" {
  const a = meanInterval(native);
  const b = meanInterval(ts);
  if (a === undefined || b === undefined) return "unknown";
  if (a[1] < b[0]) return "native";
  if (b[1] < a[0]) return "ts";
  return "same";
}

/** Which of the two is faster, and how many times. */
function fasterCell(native: Speed, ts: Speed): HTMLElement {
  const faster = fasterOf(native, ts);
  const ratio = native.hz / ts.hz;
  if (faster === "unknown") {
    return el("span", {
      class: "cell unknown",
      title: t().fasterUnknownTitle(ratio.toFixed(2)),
    }, t().fasterUnknown);
  }
  // Not null: both have a margin of error.
  const margins = t().margins(
    (native.rme ?? 0).toFixed(1),
    (ts.rme ?? 0).toFixed(1),
  );
  if (faster === "same") {
    return el("span", {
      class: "cell unknown",
      title: t().aboutTitle(ratio.toFixed(2), margins),
    }, t().about);
  }
  const times = (faster === "native" ? ratio : 1 / ratio).toFixed(2);
  // The colors of the table of webpqc: what the Web Cryptography API does,
  // and what the TypeScript implementation does.
  return el(
    "span",
    {
      class: faster === "native" ? "cell yes" : "cell ts",
      title: t().fasterTitle(faster, times, margins),
    },
    `${faster === "native" ? t().nativeFaster : t().tsFaster} ${times}×`,
  );
}

/**
 * The comparison of native-only and the TypeScript implementation by the
 * length of the message: a column for each length, and for each operation of
 * a parameter set the speeds of the two, and which of them is faster. The
 * operation is under the parameter set, in the header of its three rows, so
 * that the columns of the lengths fit the page.
 */
function renderByMessage(data: PerfData | undefined): void {
  const table = byId("by-message-speeds");
  if (data === undefined) {
    table.replaceChildren(
      el(
        "tbody",
        {},
        el("tr", {}, el("td", { class: "plain" }, t().noByMessage)),
      ),
    );
    return;
  }
  const lengths = data.messages ?? [];
  table.replaceChildren(
    el(
      "thead",
      {},
      el(
        "tr",
        {},
        el(
          "th",
          { scope: "col" },
          t().parameterSet,
          el("small", {}, t().operation),
        ),
        el(
          "th",
          { scope: "col", class: "first role" },
          t().messageSize,
          blankUnit(),
        ),
        ...lengths.map((length) =>
          el(
            "th",
            {
              scope: "col",
              class: "num",
              title: `${bytes(length)} ${t().bytes}`,
            },
            messageSize(length),
            el("small", {}, t().opsPerSec),
          )
        ),
      ),
    ),
  );
  const none = () =>
    el("td", { class: "num muted", title: t().notCompared }, "—");
  const body = el("tbody");
  for (const [prefix, name] of BUNDLE_GROUPS) {
    const rows = data.rows.filter((r) => r.id.startsWith(prefix));
    if (rows.length === 0) continue;
    body.append(groupRow(name, 2 + lengths.length));
    // The operations of a parameter set, in the order of the benchmark.
    const sets = new Map<string, Map<string, PerfRow[]>>();
    for (const row of rows) {
      const ops = sets.get(row.label) ?? new Map<string, PerfRow[]>();
      sets.set(row.label, ops.set(row.op, [...(ops.get(row.op) ?? []), row]));
    }
    for (const [label, ops] of sets) {
      for (const [op, list] of ops) {
        const at = lengths.map((length) =>
          list.find((row) => row.message === length)
        );
        const speeds = (of: "native" | "ts") =>
          at.map((row) => {
            const s = row?.[of];
            if (s === undefined) return none();
            // The faster one of the two stands out.
            const cls = row?.native !== undefined &&
                fasterOf(row.native, row.ts) === of
              ? "num strong"
              : "num";
            return el(
              "td",
              { class: cls, title: t().speedTitle(s) },
              opsPerSec(s.hz),
            );
          });
        body.append(
          el(
            "tr",
            {},
            el(
              "th",
              { scope: "rowgroup", rowspan: "3" },
              label,
              el("small", {}, PERF_OPS[op] ?? op),
            ),
            el("td", { class: "first role" }, t().nativeOnly),
            ...speeds("native"),
          ),
          el(
            "tr",
            {},
            el("td", { class: "first role" }, t().withFallback),
            ...speeds("ts"),
          ),
          el(
            "tr",
            {},
            el("td", { class: "first role" }, t().faster),
            ...at.map((row) =>
              row?.native === undefined
                ? none()
                : el("td", { class: "num" }, fasterCell(row.native, row.ts))
            ),
          ),
        );
      }
    }
  }
  table.append(body);
}

/**
 * A family of traditional algorithms which the post-quantum ones are
 * compared with: a digital signature algorithm and a key agreement of each.
 */
type Baseline = "p256" | "curve25519";

/** What an algorithm sends, in bytes. */
interface WireSizes {
  label: string;
  /** The public key, as it is sent. */
  pk: number;
  /**
   * The signature, or the ciphertext: that of a key agreement is the
   * ephemeral public key, which is sent in its place.
   */
  out: number;
  /** A traditional algorithm: the family which it is of. */
  baseline?: Baseline;
}

const sizesOf = (
  label: string,
  pk: number,
  out: number,
  baseline?: Baseline,
): WireSizes => ({ label, pk, out, ...(baseline ? { baseline } : {}) });

/**
 * The sizes of the specifications, which no runtime changes: FIPS 203, 204
 * and 205, HQC specifications v5.1, Falcon of the round 3 submission with
 * padded signatures, and draft-irtf-cfrg-concrete-hybrid-kems, as the
 * packages of this repository implement them. The public key of P-256 is the
 * uncompressed point, and its signature the two integers, as the Web
 * Cryptography API has them. A hybrid has those of both of its components.
 * The traditional algorithms are the first ones of a group.
 */
const WIRE_SIZES: { name: string; rows: WireSizes[] }[] = [
  {
    name: "Digital signatures",
    rows: [
      sizesOf("ECDSA P-256", 65, 64, "p256"),
      sizesOf("Ed25519", 32, 64, "curve25519"),
      sizesOf("ML-DSA-44", 1312, 2420),
      sizesOf("ML-DSA-65", 1952, 3309),
      sizesOf("ML-DSA-87", 2592, 4627),
      sizesOf("SLH-DSA-128s", 32, 7856),
      sizesOf("SLH-DSA-128f", 32, 17088),
      sizesOf("SLH-DSA-192s", 48, 16224),
      sizesOf("SLH-DSA-192f", 48, 35664),
      sizesOf("SLH-DSA-256s", 64, 29792),
      sizesOf("SLH-DSA-256f", 64, 49856),
      sizesOf("FN-DSA-512", 897, 666),
      sizesOf("FN-DSA-1024", 1793, 1280),
    ],
  },
  {
    name: "Key encapsulation and key agreement",
    rows: [
      sizesOf("ECDH P-256", 65, 65, "p256"),
      sizesOf("X25519", 32, 32, "curve25519"),
      sizesOf("ML-KEM-512", 800, 768),
      sizesOf("ML-KEM-768", 1184, 1088),
      sizesOf("ML-KEM-1024", 1568, 1568),
      sizesOf("MLKEM768-X25519", 1216, 1120),
      sizesOf("MLKEM768-P256", 1249, 1153),
      sizesOf("MLKEM1024-P384", 1665, 1665),
      sizesOf("HQC-1", 2241, 4433),
      sizesOf("HQC-3", 4514, 8978),
      sizesOf("HQC-5", 7237, 14421),
    ],
  },
];

/** What a browser allows a cookie, in bytes: its name and its value. */
const COOKIE_LIMIT = 4096;

/** The length of the octets in base64url, without padding. */
const base64urlLength = (octets: number) => Math.ceil(octets * 4 / 3);

/** How many times a baseline: two decimals below 10, and none from 100. */
function timesOf(ratio: number): string {
  return `${
    ratio >= 100
      ? Math.round(ratio).toLocaleString("en-US")
      : ratio.toFixed(ratio >= 10 ? 1 : 2)
  }×`;
}

/** The family which the algorithms are compared with: P-256 until chosen. */
let baseline: Baseline = "p256";

/**
 * The sizes of what the algorithms send, and how many times those of the
 * traditional algorithm of the family which is chosen.
 */
function renderVsSizes(): void {
  const table = byId("pq-vs-t-sizes");
  const head = (text: string, cls?: string, unit?: string) =>
    el(
      "th",
      { scope: "col", class: cls },
      text,
      unit === undefined ? blankUnit() : el("small", {}, unit),
    );
  table.replaceChildren(
    el(
      "thead",
      {},
      el(
        "tr",
        {},
        head(t().algorithm),
        head(t().publicKey, "num first", t().bytes),
        head(t().vsTraditional, "num"),
        head(t().signatureOrCiphertext, "num first", t().bytes),
        head(t().vsTraditional, "num"),
        head(t().asBase64url, "num first", t().characters),
      ),
    ),
  );
  const body = el("tbody");
  for (const group of WIRE_SIZES) {
    body.append(groupRow(group.name, 6));
    const base = group.rows.find((row) => row.baseline === baseline);
    if (base === undefined) continue;
    for (const row of group.rows) {
      const isBase = row === base;
      const times = (size: number, of: number) => {
        const text = timesOf(size / of);
        return el("td", {
          class: isBase ? "num muted" : "num",
          title: isBase ? undefined : t().sizeTitle(text, base.label),
        }, isBase ? "1×" : text);
      };
      const length = base64urlLength(row.out);
      const over = length > COOKIE_LIMIT;
      body.append(
        el(
          "tr",
          {},
          el(
            "th",
            { scope: "row", class: row.baseline ? "traditional" : undefined },
            row.label,
            isBase ? el("small", {}, t().baseline) : undefined,
          ),
          el("td", { class: "num first" }, bytes(row.pk)),
          times(row.pk, base.pk),
          el("td", { class: "num first" }, bytes(row.out)),
          times(row.out, base.out),
          el(
            "td",
            { class: "num first", title: over ? t().overCookie : undefined },
            bytes(length),
            // On every row, so that the numbers stay in a column.
            el("span", {
              class: over ? "over" : "over none",
              "aria-hidden": over ? undefined : "true",
            }, "†"),
          ),
        ),
      );
    }
  }
  table.append(body);
}

/** The time of an operation: three significant digits. */
function opTime(ms: number): string {
  const digits = (n: number) =>
    n >= 100 ? Math.round(n).toString() : n.toPrecision(3);
  if (ms >= 1000) return `${digits(ms / 1000)} s`;
  if (ms >= 1) return `${digits(ms)} ms`;
  return `${digits(ms * 1000)} µs`;
}

/**
 * The post-quantum algorithms whose operations are compared with those of a
 * traditional one, by the prefix of the suite, and the suite of the
 * traditional algorithm of each family: the digital signature algorithms,
 * then the key encapsulation mechanisms. A hybrid KEM is compared with the
 * key agreement of the family which is chosen, whichever its own is.
 */
const VS_KINDS: {
  groups: [prefix: string, name: string][];
  baselines: Record<Baseline, [id: string, label: string]>;
}[] = [
  {
    groups: [["mldsa", "ML-DSA"], ["slhdsa", "SLH-DSA"], ["fndsa", "FN-DSA"]],
    baselines: {
      p256: ["ecdsap256", "ECDSA P-256"],
      curve25519: ["ed25519", "Ed25519"],
    },
  },
  {
    groups: [
      ["mlkem", "ML-KEM"],
      ["hybrid", "Hybrid KEMs"],
      ["hqc", "HQC"],
    ],
    baselines: {
      p256: ["ecdhp256", "ECDH P-256"],
      curve25519: ["x25519", "X25519"],
    },
  },
];

/** The operations which the traditional algorithms are measured with. */
const VS_OPS: readonly string[] = [
  "keygen",
  "encap",
  "decap",
  "sign",
  "verify",
];

/** The names of the families, as the header of their column has them. */
const BASELINE_NAMES: Record<Baseline, string> = {
  p256: "ECDSA / ECDH P-256",
  curve25519: "Ed25519 / X25519",
};

/**
 * The time of each operation of the post-quantum algorithms, native-only and
 * in TypeScript, beside that of the same operation of the traditional
 * algorithm of the family which is chosen, and how many times that it is.
 */
function renderVsTimes(data: PerfData | undefined): void {
  const table = byId("pq-vs-t-times");
  const traditional = data?.traditional;
  // Results of the traditional algorithms alone have nothing to compare
  // with them: those of the benchmark with a filter.
  const compared = data?.rows.some((r) =>
    VS_OPS.includes(r.op) &&
    VS_KINDS.some((kind) =>
      kind.groups.some(([prefix]) => r.id.startsWith(prefix))
    )
  );
  if (data === undefined || traditional === undefined || !compared) {
    const why = data === undefined
      ? t().noPerf
      : traditional === undefined
      ? t().noTraditional
      : t().noPostQuantum;
    table.replaceChildren(
      el("tbody", {}, el("tr", {}, el("td", { class: "plain" }, why))),
    );
    return;
  }
  const head = (text: string, cls?: string, unit?: string) =>
    el(
      "th",
      { scope: "col", class: cls },
      text,
      unit === undefined ? blankUnit() : el("small", {}, unit),
    );
  table.replaceChildren(
    el(
      "thead",
      {},
      el(
        "tr",
        {},
        head(t().parameterSet),
        head(t().operation, "first role"),
        head(t().traditional, "num", BASELINE_NAMES[baseline]),
        head(t().nativeOnly, "num first", t().time),
        head(t().withFallback, "num", t().time),
        head(t().nativeVsTraditional, "num first"),
        head(t().tsVsTraditional, "num"),
      ),
    ),
  );
  const none = (title: string, first = false) =>
    el("td", { class: `num muted${first ? " first" : ""}`, title }, "—");
  const time = (s: Speed, cls: string) =>
    el("td", { class: cls, title: t().speedTitle(s) }, opTime(s.mean));
  const body = el("tbody");
  for (const kind of VS_KINDS) {
    const [baseId, baseLabel] = kind.baselines[baseline];
    const notInRuntime = t().notInRuntime(baseLabel);
    const ratio = (s: Speed, base: Speed, cls: string) => {
      const margins = s.rme === null || base.rme === null
        ? undefined
        : t().vsMargins(s.rme.toFixed(1), base.rme.toFixed(1));
      const text = timesOf(s.mean / base.mean);
      return el(
        "td",
        { class: cls, title: t().timeTitle(text, baseLabel, margins) },
        text,
      );
    };
    for (const [prefix, name] of kind.groups) {
      const rows = data.rows.filter((r) =>
        r.id.startsWith(prefix) && VS_OPS.includes(r.op)
      );
      if (rows.length === 0) continue;
      body.append(groupRow(name, 7));
      const sets = new Map<string, PerfRow[]>();
      for (const row of rows) {
        sets.set(row.label, [...(sets.get(row.label) ?? []), row]);
      }
      // Why there is no native number, as in the table of the performance.
      const notNative = prefix === "fndsa" || prefix === "hqc"
        ? t().notInApi
        : t().notDelegated;
      for (const [label, list] of sets) {
        list.forEach((row, i) => {
          const tr = el("tr");
          if (i === 0) {
            tr.append(
              el(
                "th",
                { scope: "rowgroup", rowspan: String(list.length) },
                label,
              ),
            );
          }
          const base: TraditionalRow | undefined = traditional.find((r) =>
            r.id === baseId && r.op === row.op
          );
          tr.append(
            el("td", { class: "first role" }, PERF_OPS[row.op] ?? row.op),
            base === undefined
              ? none(notInRuntime)
              : time(base.speed, "num muted"),
            row.native === undefined
              ? none(notNative, true)
              : time(row.native, "num first"),
            time(row.ts, "num"),
            base === undefined
              ? none(notInRuntime, true)
              : row.native === undefined
              ? none(notNative, true)
              : ratio(row.native, base.speed, "num first strong"),
            base === undefined
              ? none(notInRuntime)
              : ratio(row.ts, base.speed, "num strong"),
          );
          body.append(tr);
        });
      }
    }
  }
  table.append(body);
}

/**
 * A tab of the performance, whose results are those of `results`, which two
 * tabs of the same file share: shows that of the runtime which is chosen in
 * it, of those which the benchmark ran on, and what the benchmark recorded
 * of how it was measured. Returns what shows it again, in the other
 * language.
 */
function perfTab(
  panel: HTMLElement,
  table: HTMLElement,
  results: Promise<PerfFile | undefined>,
  renderTable: (data: PerfData | undefined) => void,
): () => void {
  // Node.js until another is chosen, if the benchmark ran on Node.js.
  let file: PerfFile | undefined;
  let loaded = false;
  let runtime = "node";
  const all = <T extends Element = HTMLElement>(selector: string): T[] => [
    ...panel.querySelectorAll<T>(selector),
  ];
  const runtimeSwitches = all<HTMLButtonElement>("[data-runtime]");
  const render = (): void => {
    const runs = file?.runs ?? [];
    if (loaded && !runs.some((run) => run.runtime.id === runtime)) {
      runtime = runs.find((run) => run.runtime.id === "node")?.runtime.id ??
        runs[0]?.runtime.id ?? runtime;
    }
    const perfData = runs.find((run) => run.runtime.id === runtime);
    for (const button of runtimeSwitches) {
      const id = button.dataset.runtime;
      button.setAttribute("aria-pressed", String(id === runtime));
      // A runtime which the benchmark did not run on, once that is known.
      button.disabled = loaded && !runs.some((run) => run.runtime.id === id);
    }
    if (loaded) renderTable(perfData);
    else table.replaceChildren();
    for (const node of all("[data-perf]")) {
      node.hidden = perfData === undefined;
    }
    // The switch, if there is more than the one runtime.
    for (const node of all("[data-perf-switch]")) {
      node.hidden = loaded && runs.length < 2;
    }
    // What the results of an earlier benchmark do not have is undefined, as
    // are the runner of GitHub Actions elsewhere and what is not known of the
    // machine.
    const { cores, memory, runner, timing } = perfData ?? {};
    const fields: Record<string, string | undefined> = {
      measuredAt: perfData?.measuredAt,
      revision: perfData?.revision,
      runtime: perfData &&
        `${perfData.runtime.name} ${perfData.runtime.version}`,
      platform: perfData?.platform,
      os: perfData?.os,
      kernel: perfData?.kernel,
      cpu: perfData?.cpu,
      // None of them is not said: the list names only those which matter.
      cpuFeatures: perfData?.cpuFeatures?.join(", ") || undefined,
      liboqsVersion: perfData?.liboqsVersion,
      cores: cores?.toString(),
      memory: memory === undefined ? undefined : (memory / 2 ** 30).toFixed(1),
      runner: runner?.environment,
      image: runner?.image,
      time: timing?.time.toString(),
      warmup: timing?.warmup.toString(),
      rounds: timing?.rounds.toString(),
      message: timing?.message.toString(),
    };
    for (const node of all("[data-perf-if]")) {
      node.hidden = fields[node.dataset.perfIf ?? ""] === undefined;
    }
    if (perfData === undefined) return;
    for (const node of all("[data-perf-field]")) {
      node.textContent = fields[node.dataset.perfField ?? ""] ?? "";
    }
    for (const node of all<Element>("a[data-perf-run]")) {
      if (runner) node.setAttribute("href", runner.url);
    }
    linkRevision("a[data-perf-revision]", perfData.revision, panel);
  };
  for (const button of runtimeSwitches) {
    button.addEventListener("click", () => {
      runtime = button.dataset.runtime ?? runtime;
      render();
    });
  }
  render();
  void results.then((data) => {
    file = data;
    loaded = true;
    render();
  });
  return render;
}
// The comparison with the traditional algorithms is of the same results as
// the performance: the benchmark measures both in one run, and the file is
// fetched once for the two tabs.
const perfResults = load<PerfFile>("./perf.json");
const renderPerfTab = perfTab(
  byId("perf"),
  byId("perf-speeds"),
  perfResults,
  renderPerf,
);
const renderByMessageTab = perfTab(
  byId("by-message"),
  byId("by-message-speeds"),
  load<PerfFile>("./by-message.json"),
  renderByMessage,
);
const renderVsTab = perfTab(
  byId("pq-vs-t"),
  byId("pq-vs-t-times"),
  perfResults,
  renderVsTimes,
);
const baselineSwitches = [
  ...document.querySelectorAll<HTMLButtonElement>("[data-baseline]"),
];
function renderVs(): void {
  for (const button of baselineSwitches) {
    button.setAttribute(
      "aria-pressed",
      String(button.dataset.baseline === baseline),
    );
  }
  renderVsSizes();
  renderVsTab();
}
for (const button of baselineSwitches) {
  button.addEventListener("click", () => {
    baseline = button.dataset.baseline as Baseline;
    renderVs();
  });
}
renderVs();
// Before the results of the runtimes are awaited, so that the sizes and the
// performance follow the language however long those take.
document.addEventListener("langchange", () => {
  renderBundleTab();
  renderPerfTab();
  renderByMessageTab();
  renderVs();
});

const results = await load<{ runtimes: Record<string, ProbeResult> }>(
  "./results.json",
);
const cols = columns(results?.runtimes ?? {}, undefined);

/** A fact of a list of them: what it is, and its value. */
function fact(
  name: string,
  value: (Node | string)[],
  attrs: Record<string, string | undefined> = {},
): HTMLElement {
  return el("div", {}, el("dt", {}, name), el("dd", attrs, ...value));
}

/**
 * The versions of the packages which the runtimes were probed with, and the
 * revision of their sources: once if all the results have the same ones, and
 * else for each set of runtimes, as a run can probe only some of them.
 * Nothing if no result has them.
 */
function renderSources(): void {
  const sets = new Map<string, { source?: Source; runtimes: Set<string> }>();
  for (const [, data, kind] of [...cols.browsers, ...cols.servers]) {
    if (data === undefined) continue;
    const { source, runtime } = data;
    const key = source === undefined
      ? ""
      : JSON.stringify([source.revision, Object.entries(source.packages)]);
    const set = sets.get(key) ?? { source, runtimes: new Set() };
    // As the header of its column tells it from the others: workerd has a
    // column without the flag, and one with it.
    set.runtimes.add(
      kind === "you"
        ? t().yourBrowser
        : `${runtime.name} ${runtime.version}`.trim() +
          (runtime.flags ? ` (${t().withFlag})` : ""),
    );
    sets.set(key, set);
  }
  const list = [...sets.values()];
  const container = byId("webpqc-sources");
  if (!list.some((set) => set.source !== undefined)) {
    container.replaceChildren();
    return;
  }
  // The one of the most runtimes first, and those without one last.
  list.sort((a, b) =>
    Number(a.source === undefined) - Number(b.source === undefined) ||
    b.runtimes.size - a.runtimes.size
  );
  container.replaceChildren(...list.map(({ source, runtimes }) => {
    const facts = el("dl", { class: "facts" });
    if (source === undefined) {
      facts.append(fact(t().packages, [t().sourceNotRecorded]));
    } else {
      facts.append(
        fact(
          t().packages,
          Object.entries(source.packages).map(([name, version]) =>
            el(
              "span",
              {},
              el("a", { href: `${NPM}/@webpqc/${name}` }, `@webpqc/${name}`),
              " ",
              el("strong", {}, version),
            )
          ),
          { class: "list" },
        ),
        fact(t().source, [revisionLink(source.revision)], {
          title: t().sourceTitle,
        }),
      );
    }
    if (list.length > 1) {
      facts.append(fact(t().probedRuntimes, [[...runtimes].join(", ")]));
    }
    return facts;
  }));
}

function render(): void {
  for (const kind of KINDS) {
    renderNative(kind, cols[kind]);
    renderWebpqc(kind, cols[kind]);
  }
  renderSources();
}
render();

// The tables again in the other language. The details are cleared, as they
// were in the previous one.
const placeholders = KINDS.flatMap((kind) =>
  [`detail-${kind}`, `webpqc-detail-${kind}`].map((id) => {
    const detail = byId(id);
    return [detail, [...detail.childNodes]] as const;
  })
);
document.addEventListener("langchange", () => {
  onYou.length = 0;
  render();
  for (const [detail, nodes] of placeholders) detail.replaceChildren(...nodes);
});

/**
 * Probes this browser in a worker, so that the page responds meanwhile: the
 * TypeScript implementations take a second.
 */
function probeInWorker(): Promise<ProbeResult> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./probe-worker.js", import.meta.url), {
      type: "module",
    });
    const settle = (message: WorkerMessage) => {
      worker.terminate();
      if (message.result !== undefined) resolve(message.result);
      else reject(new Error(message.error ?? "The worker failed."));
    };
    worker.onmessage = (e: MessageEvent<WorkerMessage>) => settle(e.data);
    worker.onerror = (e) => settle({ error: e.message });
  });
}

// Probe this browser, once the check button is pressed.
checkYou = async () => {
  if (youState !== "idle") return;
  youState = "probing";
  for (const update of onYou) update();
  try {
    let you: ProbeResult;
    try {
      you = await probeInWorker();
    } catch {
      // A browser without module workers: in this thread.
      // Without the slow parameter sets, which would stop the page.
      you = await runProbe({ slow: false });
    }
    // The first column is the one of this browser.
    const column = cols.browsers[0];
    if (column[2] === "you") column[1] = you;
    youState = "done";
  } catch (e: unknown) {
    console.error(e);
    // It can be checked again.
    youState = "idle";
  }
  for (const update of onYou) update();
  // This browser was probed with the packages of this page.
  renderSources();
};
