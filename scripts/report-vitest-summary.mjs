import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { relative } from "node:path";

const reportPath = process.argv[2] ?? "test-results/vitest.json";
const summaryPath = process.env.GITHUB_STEP_SUMMARY;

if (!existsSync(reportPath)) {
  const missingMsg = `### 🧪 Test Suite Execution Summary\n\n🔴 **FAILED** — Vitest JSON report not found at \`${reportPath}\`.\n`;
  if (summaryPath) {
    appendFileSync(summaryPath, missingMsg, "utf8");
  } else {
    console.log(missingMsg);
  }
  process.exit(0);
}

const data = JSON.parse(readFileSync(reportPath, "utf8"));
const suites = Array.isArray(data.testResults) ? data.testResults : [];

const total = Number(data.numTotalTests ?? 0);
const passed = Number(data.numPassedTests ?? 0);
const failed = Number(data.numFailedTests ?? 0);
const skipped = Number(data.numPendingTests ?? 0);
const startMs = Number(data.startTime ?? 0);
const endMs = suites.reduce(
  (max, s) => Math.max(max, Number(s.endTime ?? 0)),
  startMs,
);
const durationSec = Math.max(0, (endMs - startMs) / 1000).toFixed(2);
const statusBadge =
  failed === 0 && Boolean(data.success) ? "🟢 **PASSED**" : "🔴 **FAILED**";

const lines = [
  "### 🧪 Test Suite Execution Summary",
  "",
  "| Status | Total Tests | Passed | Failed | Skipped | Duration |",
  "| :---: | :---: | :---: | :---: | :---: | :---: |",
  `| ${statusBadge} | ${total} | ${passed} | ${failed} | ${skipped} | ${durationSec}s |`,
  "",
  "#### 📊 Results by Test Suite",
  "",
  "| Suite | Tests | Result | Duration |",
  "| :--- | :---: | :---: | :---: |",
];

const failures = [];

for (const suite of suites) {
  const fileRel = suite.name ? relative(process.cwd(), suite.name) : "unknown";
  const assertions = Array.isArray(suite.assertionResults)
    ? suite.assertionResults
    : [];
  const suiteDuration = Math.max(
    0,
    (Number(suite.endTime ?? 0) - Number(suite.startTime ?? 0)) / 1000,
  ).toFixed(2);
  const suitePassed = suite.status === "passed";
  lines.push(
    `| \`${fileRel}\` | ${assertions.length} | ${suitePassed ? "✅ Pass" : "❌ Fail"} | ${suiteDuration}s |`,
  );

  for (const test of assertions) {
    if (test.status === "failed") {
      const lineNo = test.location?.line ?? 1;
      const msg = (test.failureMessages ?? ["Test failed"]).join("\n");
      const firstLine = msg.split("\n")[0]?.replaceAll("\r", "") ?? "Test failed";
      // Pillar 5: Inline GitHub PR diff annotation
      console.log(
        `::error file=${fileRel},line=${lineNo}::${test.fullName ?? test.title}: ${firstLine}`,
      );
      failures.push({
        file: fileRel,
        name: test.fullName ?? test.title ?? "Unnamed test",
        trace: msg,
      });
    }
  }
}

if (failures.length > 0) {
  lines.push("", "#### ❌ Failure Diagnostics", "");
  for (const f of failures) {
    lines.push(
      "<details>",
      `<summary>❌ <b>FAIL: ${f.name} (${f.file})</b></summary>`,
      "",
      "```text",
      f.trace,
      "```",
      "</details>",
      "",
    );
  }
}

lines.push("");
const markdown = lines.join("\n");

if (summaryPath) {
  appendFileSync(summaryPath, markdown, "utf8");
} else {
  console.log(markdown);
}
