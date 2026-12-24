import { readFileSync, readdirSync, statSync } from "node:fs";
import type { Dirent } from "node:fs";
import { extname, join, sep } from "node:path";
import { EXECUTABLE_ASSET_EXTS, SKILL_FILENAME } from "./skills.js";

const IGNORE_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "out",
  "coverage",
  "vendor",
  ".next",
  ".turbo",
  ".venv",
  "venv",
  "__pycache__",
  ".mypy_cache",
  ".pytest_cache",
  ".ruff_cache",
]);

const BINARY_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".pdf",
  ".zip",
  ".gz",
  ".tar",
  ".tgz",
  ".7z",
  ".rar",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".eot",
  ".mp3",
  ".mp4",
  ".mov",
  ".avi",
  ".so",
  ".dll",
  ".dylib",
  ".exe",
  ".bin",
  ".class",
  ".jar",
  ".wasm",
]);

const MAX_FILE_BYTES = 1_000_000;

function toPosix(path: string): string {
  return path.split(sep).join("/");
}

function readEntries(dir: string): Dirent<string>[] {
  try {
    return readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
}

/** True when `rel` is, or is inside, one of the excluded paths. */
export function isExcluded(rel: string, excludes: string[]): boolean {
  return excludes.some((entry) => {
    const clean = entry.replace(/\/+$/, "");
    if (clean.length === 0) {
      return false;
    }
    return rel === clean || rel.startsWith(`${clean}/`);
  });
}

function shouldSkipFile(fullPath: string): boolean {
  if (BINARY_EXTS.has(extname(fullPath).toLowerCase())) {
    return true;
  }
  try {
    return statSync(fullPath).size > MAX_FILE_BYTES;
  } catch {
    return true;
  }
}

function hasSkillFile(entries: Dirent<string>[]): boolean {
  return entries.some((entry) => entry.isFile() && entry.name.toLowerCase() === SKILL_FILENAME);
}

/** Recursively list text files under `root` (relative, forward-slash paths). */
export function walkFiles(root: string, excludes: string[] = []): string[] {
  const results: string[] = [];

  const visit = (dir: string, relDir: string, inSkill: boolean): void => {
    const entries = readEntries(dir);
    const insideSkill = inSkill || hasSkillFile(entries);
    for (const entry of entries) {
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (isExcluded(rel, excludes)) {
          continue;
        }
        if (entry.name === "node_modules") {
          // Skill-bundled dependencies are a supply-chain signal; inspect them
          // only when the folder belongs to a skill.
          if (insideSkill) {
            visit(join(dir, entry.name), rel, true);
          }
          continue;
        }
        if (IGNORE_DIRS.has(entry.name)) {
          continue;
        }
        visit(join(dir, entry.name), rel, insideSkill);
      } else if (entry.isFile()) {
        if (isExcluded(rel, excludes)) {
          continue;
        }
        const ext = extname(entry.name).toLowerCase();
        if (BINARY_EXTS.has(ext)) {
          if (insideSkill && EXECUTABLE_ASSET_EXTS.has(ext)) {
            results.push(rel);
          }
          continue;
        }
        if (shouldSkipFile(join(dir, entry.name))) {
          continue;
        }
        results.push(rel);
      }
    }
  };

  visit(root, "", false);
  results.sort();
  return results;
}

export function readText(root: string, relativePath: string): string {
  return readFileSync(join(root, relativePath), "utf8");
}
