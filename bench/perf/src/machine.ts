/**
 * The machine which runs the benchmark, as far as the numbers depend on it:
 * its operating system, and the instruction set extensions of its processor.
 */

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { type as osType, version as osVersion } from "node:os";

/**
 * The name and the version of the operating system, e.g. `Ubuntu 24.04.3
 * LTS`: of the distribution on Linux, which `node:os` does not tell.
 */
export function osName(): string {
  try {
    if (process.platform === "linux") {
      const text = readFileSync("/etc/os-release", "utf8");
      const name = /^PRETTY_NAME=(.*)$/m.exec(text)?.[1].trim();
      if (name) return name.replace(/^(["'])(.*)\1$/, "$2");
    } else if (process.platform === "darwin") {
      const version = execFileSync("sw_vers", ["-productVersion"]).toString();
      return `macOS ${version.trim()}`;
    } else if (process.platform === "win32") {
      // e.g. `Windows 11 Pro`.
      return osVersion();
    }
  } catch {
    // The name of the kernel, below.
  }
  return osType();
}

/**
 * The extensions which the implementations of a runtime may use for SHA-2,
 * SHA-3 and the arithmetic of the algorithms, by the name which the kernel
 * gives them.
 */
const FEATURES: Record<string, [flag: string, name: string][]> = {
  x64: [
    ["avx2", "AVX2"],
    ["avx512f", "AVX-512"],
    ["sha_ni", "SHA-NI"],
    ["vaes", "VAES"],
  ],
  arm64: [
    ["asimd", "NEON"],
    ["sha2", "SHA2"],
    ["sha512", "SHA512"],
    ["sha3", "SHA3"],
    ["sve", "SVE"],
  ],
};

/**
 * Which of {@link FEATURES} the first processor has. Undefined where they are
 * not known: not on Linux, or on another architecture.
 */
export function cpuFeatures(): string[] | undefined {
  const known = FEATURES[process.arch];
  if (process.platform !== "linux" || known === undefined) return undefined;
  let text: string;
  try {
    text = readFileSync("/proc/cpuinfo", "utf8");
  } catch {
    return undefined;
  }
  // `flags` on x86, `Features` on Arm.
  const line = /^(?:flags|Features)\s*:(.*)$/m.exec(text)?.[1];
  if (line === undefined) return undefined;
  const flags = new Set(line.trim().split(/\s+/));
  return known.filter(([flag]) => flags.has(flag)).map(([, name]) => name);
}
