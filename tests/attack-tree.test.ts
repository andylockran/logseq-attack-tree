import { describe, expect, it } from "vitest";
import type { RawLogseqBlock } from "../src/model.js";
import { parseAttackTree } from "../src/parser.js";
import { evaluateAttackTree, summarizeAttackTree } from "../src/evaluator.js";
import { renderAttackTreeSvg } from "../src/renderer.js";
import {
  exportToDeciduousYaml,
  exportToMermaid,
  exportToThreatComposerJson,
} from "../src/exporters.js";

const SAMPLE_DB_BLOCK: RawLogseqBlock = {
  uuid: "goal-1",
  title: "Steal Host Credentials from docker sbx {{renderer :attack-tree}}",
  tags: ["AttackGoal"],
  properties: { gate: "OR", status: "open" },
  children: [
    {
      uuid: "atk-1",
      title: "Host Proxy Credential Theft [[CVE-2026-136998]]",
      tags: ["Attack"],
      properties: {
        gate: "AND",
        status: "open",
        stride: ["S", "I", "R"],
        mitre: [{ title: "T1195.002" }, { title: "T1552" }],
      },
      children: [
        {
          uuid: "atk-1a",
          title: "Push malicious 3rd-party kit update",
          tags: ["Attack"],
          properties: { status: "open" },
          children: [
            {
              uuid: "mit-1a",
              title: "Upgrade Docker Sandboxes >= 0.55.0",
              tags: ["Mitigation"],
              properties: { status: "done" },
            },
          ],
        },
        {
          uuid: "atk-1b",
          title: "Host proxy forwards real secret to attacker domain",
          tags: ["Attack"],
          properties: { status: "open" },
        },
      ],
    },
    {
      uuid: "atk-2",
      title: "Workspace Booby-Trap (.git/hooks)",
      tags: ["Attack"],
      properties: { status: "open", stride: "T, E" },
      children: [
        {
          uuid: "mit-2",
          title: "Review hidden git diffs before running host commands",
          tags: ["Mitigation"],
          properties: { status: "open" },
        },
      ],
    },
    {
      uuid: "fact-1",
      title: "Agent executes inside hardware-isolated microVM",
      tags: ["Fact"],
    },
  ],
};

describe("parseAttackTree", () => {
  it("parses Logseq DB tags, properties, STRIDE, and MITRE/CVE references", () => {
    const tree = parseAttackTree(SAMPLE_DB_BLOCK);
    expect(tree.type).toBe("goal");
    expect(tree.label).toBe("Steal Host Credentials from docker sbx");
    expect(tree.gate).toBe("OR");
    expect(tree.children).toHaveLength(3);

    const proxyAttack = tree.children[0]!;
    expect(proxyAttack.type).toBe("attack");
    expect(proxyAttack.gate).toBe("AND");
    expect(proxyAttack.stride).toEqual(["S", "I", "R"]);
    expect(proxyAttack.mitre).toContain("T1195.002");
    expect(proxyAttack.mitre).toContain("T1552");
    expect(proxyAttack.mitre).toContain("CVE-2026-136998");
  });

  it("parses legacy Markdown inline properties and bracketed gates", () => {
    const mdBlock: RawLogseqBlock = {
      uuid: "md-1",
      content: "GOAL: Exfiltrate DynamoDB PII\ngate:: AND",
      children: [
        {
          uuid: "md-2",
          content: "[OR] Malicious npm package T1195.002\ntype:: attack\nstride:: T",
          children: [
            {
              uuid: "md-3",
              content: "MITIGATION: Pin commit SHA\nstatus:: done",
            },
          ],
        },
      ],
    };

    const tree = parseAttackTree(mdBlock);
    expect(tree.type).toBe("goal");
    expect(tree.gate).toBe("AND");
    expect(tree.children[0]?.type).toBe("attack");
    expect(tree.children[0]?.mitre).toContain("T1195.002");
    expect(tree.children[0]?.children[0]?.type).toBe("mitigation");
    expect(tree.children[0]?.children[0]?.status).toBe("done");
  });
});

describe("evaluateAttackTree (AND/OR formal semantics)", () => {
  it("blocks an AND branch when one required child is mitigated, while OR goal stays exposed due to unmitigated sibling", () => {
    const evaluated = evaluateAttackTree(parseAttackTree(SAMPLE_DB_BLOCK));

    // Path 1 (AND) has atk-1a blocked by mit-1a (done) -> whole Path 1 is blocked!
    const path1 = evaluated.children[0]!;
    expect(path1.exposed).toBe(false);
    expect(path1.children[0]?.exposed).toBe(false);
    expect(path1.children[1]?.exposed).toBe(true);

    // Path 2 only has an OPEN mitigation -> still exposed!
    const path2 = evaluated.children[1]!;
    expect(path2.exposed).toBe(true);

    // Root goal is OR -> still exposed because Path 2 is open!
    expect(evaluated.exposed).toBe(true);

    const summary = summarizeAttackTree(evaluated);
    expect(summary.exposedGoals).toBe(1);
    expect(summary.completedMitigations).toBe(1);
    expect(summary.mitigations).toBe(2);
    expect(summary.facts).toBe(1);
  });

  it("marks OR goal defended once every attack branch is blocked", () => {
    const cloned: RawLogseqBlock = structuredClone(SAMPLE_DB_BLOCK);
    cloned.children![1]!.children![0]!.properties = { status: "done" };

    const evaluated = evaluateAttackTree(parseAttackTree(cloned));
    expect(evaluated.exposed).toBe(false);
    expect(summarizeAttackTree(evaluated).exposedGoals).toBe(0);
  });
});

describe("renderAttackTreeSvg", () => {
  it("renders valid SVG with gate badges and escapes XML/XSS payloads", () => {
    const xssBlock: RawLogseqBlock = {
      uuid: "xss-1",
      title: 'Goal <script>alert("xss")</script>',
      tags: ["AttackGoal"],
      children: [
        {
          uuid: "xss-2",
          title: "Attack & Pivot",
          tags: ["Attack"],
        },
      ],
    };

    const svg = renderAttackTreeSvg(evaluateAttackTree(parseAttackTree(xssBlock)));
    expect(svg).toContain("<svg ");
    expect(svg).toContain("</svg>");
    expect(svg).not.toContain("<script>");
    expect(svg).toContain("&lt;script&gt;");
    expect(svg).toContain("EXPOSED");
  });
});

describe("exporters", () => {
  it("exports valid Deciduous YAML, Mermaid flowchart, and AWS Threat Composer JSON", () => {
    const evaluated = evaluateAttackTree(parseAttackTree(SAMPLE_DB_BLOCK));

    const deciduous = exportToDeciduousYaml(evaluated);
    expect(deciduous).toContain("title:");
    expect(deciduous).toContain("facts:");
    expect(deciduous).toContain("attacks:");
    expect(deciduous).toContain("mitigations:");
    expect(deciduous).toContain("goals:");
    expect(deciduous).toContain("from:");

    const mermaid = exportToMermaid(evaluated);
    expect(mermaid).toContain("flowchart TD");
    expect(mermaid).toContain("-->|OR|");
    expect(mermaid).toContain("-->|AND|");
    expect(mermaid).toContain('-. "blocks" .->');

    const tcJson = JSON.parse(exportToThreatComposerJson(evaluated)) as {
      schema: number;
      threats: unknown[];
      mitigations: unknown[];
      assumptions: unknown[];
      mitigationLinks: unknown[];
    };
    expect(tcJson.schema).toBe(1);
    expect(tcJson.threats.length).toBeGreaterThanOrEqual(3);
    expect(tcJson.mitigations.length).toBe(2);
    expect(tcJson.assumptions.length).toBe(1);
    expect(tcJson.mitigationLinks.length).toBe(2);
  });
});
