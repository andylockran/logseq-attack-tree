import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";

const version = process.argv[2];
if (!version) {
  console.error("Usage: node scripts/generate-changelog.mjs <version>");
  process.exit(1);
}

const cleanVersion = version.replace(/^v/, "");
const today = new Date().toISOString().slice(0, 10);

function getLastTag() {
  try {
    return execFileSync("git", ["describe", "--tags", "--abbrev=0"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return null;
  }
}

const lastTag = getLastTag();
const range = lastTag ? `${lastTag}..HEAD` : "HEAD";
const rawLog = execFileSync(
  "git",
  ["log", range, "--pretty=format:%s%x1f%b%x1e"],
  { encoding: "utf8" },
);

const buckets = {
  breaking: [],
  features: [],
  fixes: [],
  perf: [],
  docs: [],
  maintenance: [],
};

const conventionalRe = /^([a-z]+)(?:\(([^)]+)\))?(!)?:\s*(.+)$/i;

for (const record of rawLog.split("\x1e")) {
  const trimmed = record.trim();
  if (!trimmed) continue;
  const [subject = "", body = ""] = trimmed.split("\x1f");
  if (/^chore\(release\):/i.test(subject)) continue;

  const match = conventionalRe.exec(subject.trim());
  const type = match?.[1]?.toLowerCase() ?? "other";
  const scope = match?.[2] ? `**${match[2]}**: ` : "";
  const isBang = Boolean(match?.[3]);
  const description = match?.[4]?.trim() ?? subject.trim();
  const bullet = `- ${scope}${description}`;

  if (isBang || /BREAKING CHANGE:/i.test(body)) {
    buckets.breaking.push(bullet);
  } else if (type === "feat") {
    buckets.features.push(bullet);
  } else if (type === "fix") {
    buckets.fixes.push(bullet);
  } else if (type === "perf") {
    buckets.perf.push(bullet);
  } else if (type === "docs") {
    buckets.docs.push(bullet);
  } else if (type === "refactor" || type === "ci" || type === "test" || type === "chore") {
    buckets.maintenance.push(bullet);
  } else {
    buckets.maintenance.push(bullet);
  }
}

const sectionLines = [`## [${cleanVersion}] - ${today}`, ""];

const sections = [
  ["### ⚠️ Breaking Changes", buckets.breaking],
  ["### ✨ New Features", buckets.features],
  ["### 🐛 Bug Fixes", buckets.fixes],
  ["### 🚀 Performance Improvements", buckets.perf],
  ["### 📚 Documentation", buckets.docs],
  ["### 🔧 Maintenance & Internal", buckets.maintenance],
];

let addedAny = false;
for (const [heading, items] of sections) {
  if (items.length > 0) {
    addedAny = true;
    sectionLines.push(heading, ...items, "");
  }
}

if (!addedAny) {
  sectionLines.push("### 🔧 Maintenance & Internal", "- Routine release.", "");
}

const newSection = sectionLines.join("\n");
const changelogPath = "CHANGELOG.md";
const header =
  "# Changelog\n\nAll notable changes to this project will be documented in this file.\n\nThe format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).\n\n";

if (!existsSync(changelogPath)) {
  writeFileSync(changelogPath, `${header}${newSection}`, "utf8");
} else {
  const existing = readFileSync(changelogPath, "utf8");
  const idx = existing.indexOf("\n## [");
  if (idx !== -1) {
    const updated =
      existing.slice(0, idx + 1) + newSection + "\n" + existing.slice(idx + 1);
    writeFileSync(changelogPath, updated, "utf8");
  } else {
    writeFileSync(changelogPath, `${existing.trimEnd()}\n\n${newSection}`, "utf8");
  }
}

console.log(newSection);
