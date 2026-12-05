import type { EvaluatedAttackNode } from "./model.js";

function yamlEscape(text: string): string {
  return JSON.stringify(text);
}

/**
 * Export an Attack Tree to valid Deciduous YAML (facts, attacks, mitigations, goals).
 * Note: In Deciduous, edges point from prerequisite -> dependent node (`from:`).
 * In an outliner Attack Tree, children are prerequisites/mitigations of their parent,
 * so child attacks feed into parent attacks/goals, while mitigations point from the attack they block.
 */
export function exportToDeciduousYaml(root: EvaluatedAttackNode): string {
  const facts: Array<{ id: string; label: string }> = [];
  const attacks: Array<{ id: string; label: string; from: string[] }> = [];
  const mitigations: Array<{ id: string; label: string; from: string[] }> = [];
  const goals: Array<{ id: string; label: string; from: string[] }> = [];

  function decorateLabel(node: EvaluatedAttackNode): string {
    const tags: string[] = [];
    if (node.mitre.length > 0) tags.push(node.mitre.join(", "));
    if (node.stride.length > 0) tags.push(`STRIDE:${node.stride.join("")}`);
    if (node.type === "mitigation") {
      tags.unshift(node.status === "done" ? "DONE" : node.status.toUpperCase());
    }
    return tags.length > 0 ? `[${tags.join(" | ")}] ${node.label}` : node.label;
  }

  function walk(node: EvaluatedAttackNode, parent: EvaluatedAttackNode | null): void {
    const childPrereqIds = node.children
      .filter((c) => c.type === "attack" || c.type === "fact" || c.type === "goal")
      .map((c) => c.id);

    if (node.type === "fact") {
      facts.push({ id: node.id, label: decorateLabel(node) });
    } else if (node.type === "goal") {
      goals.push({ id: node.id, label: decorateLabel(node), from: childPrereqIds });
    } else if (node.type === "attack") {
      attacks.push({ id: node.id, label: decorateLabel(node), from: childPrereqIds });
    } else if (node.type === "mitigation") {
      mitigations.push({
        id: node.id,
        label: decorateLabel(node),
        from: parent ? [parent.id] : [],
      });
    }

    for (const child of node.children) {
      walk(child, node);
    }
  }

  walk(root, null);

  const lines: string[] = [`title: ${yamlEscape(`Attack Tree: ${root.label}`)}`, ""];

  if (facts.length > 0) {
    lines.push("facts:");
    for (const f of facts) {
      lines.push(`  - ${f.id}: ${yamlEscape(f.label)}`);
    }
    lines.push("");
  }

  if (attacks.length > 0) {
    lines.push("attacks:");
    for (const a of attacks) {
      lines.push(`  - ${a.id}:`);
      lines.push(`      label: ${yamlEscape(a.label)}`);
      if (a.from.length > 0) {
        lines.push("      from:");
        for (const src of a.from) {
          lines.push(`        - ${src}`);
        }
      }
    }
    lines.push("");
  }

  if (mitigations.length > 0) {
    lines.push("mitigations:");
    for (const m of mitigations) {
      lines.push(`  - ${m.id}:`);
      lines.push(`      label: ${yamlEscape(m.label)}`);
      if (m.from.length > 0) {
        lines.push("      from:");
        for (const src of m.from) {
          lines.push(`        - ${src}`);
        }
      }
    }
    lines.push("");
  }

  if (goals.length > 0) {
    lines.push("goals:");
    for (const g of goals) {
      lines.push(`  - ${g.id}:`);
      lines.push(`      label: ${yamlEscape(g.label)}`);
      if (g.from.length > 0) {
        lines.push("      from:");
        for (const src of g.from) {
          lines.push(`        - ${src}`);
        }
      }
    }
    lines.push("");
  }

  return lines.join("\n").trimEnd() + "\n";
}

function mermaidEscape(text: string): string {
  return text.replaceAll('"', "'").replaceAll("\n", " ");
}

/**
 * Export an Attack Tree to a Mermaid `flowchart TD` diagram ready for GitHub/Forgejo.
 */
export function exportToMermaid(root: EvaluatedAttackNode): string {
  const lines: string[] = [
    "flowchart TD",
    "    classDef goalExposed fill:#451A03,stroke:#F59E0B,color:#FEF3C7,stroke-width:2px",
    "    classDef goalBlocked fill:#064E3B,stroke:#10B981,color:#D1FAE5,stroke-width:2px",
    "    classDef attackExposed fill:#450A0A,stroke:#EF4444,color:#FEE2E2,stroke-width:2px",
    "    classDef attackBlocked fill:#1E293B,stroke:#10B981,color:#D1FAE5,stroke-width:2px",
    "    classDef mitigationDone fill:#064E3B,stroke:#10B981,color:#D1FAE5,stroke-width:2px",
    "    classDef mitigationOpen fill:#172554,stroke:#3B82F6,color:#DBEAFE,stroke-dasharray:5 5",
    "    classDef factNode fill:#27272A,stroke:#71717A,color:#F4F4F5",
  ];

  function classFor(node: EvaluatedAttackNode): string {
    if (node.type === "goal") return node.exposed ? "goalExposed" : "goalBlocked";
    if (node.type === "attack") return node.exposed ? "attackExposed" : "attackBlocked";
    if (node.type === "mitigation") return node.status === "done" ? "mitigationDone" : "mitigationOpen";
    return "factNode";
  }

  function walk(node: EvaluatedAttackNode): void {
    const suffix = node.mitre.length > 0 ? ` (${node.mitre.slice(0, 2).join(", ")})` : "";
    lines.push(`    ${node.id}["${mermaidEscape(node.label + suffix)}"]:::${classFor(node)}`);
    for (const child of node.children) {
      walk(child);
      if (child.type === "mitigation") {
        const verb = child.status === "done" ? "blocks" : "planned";
        lines.push(`    ${child.id} -. "${verb}" .-> ${node.id}`);
      } else {
        lines.push(`    ${node.id} -->|${node.gate}| ${child.id}`);
      }
    }
  }

  walk(root);
  return lines.join("\n") + "\n";
}

/**
 * Export an Attack Tree to an AWS Threat Composer (.tc.json) workspace.
 */
export function exportToThreatComposerJson(root: EvaluatedAttackNode): string {
  const assumptions: Array<{ id: string; numericId: number; content: string }> = [];
  const mitigations: Array<{ id: string; numericId: number; content: string }> = [];
  const threats: Array<Record<string, unknown>> = [];
  const mitigationLinks: Array<{ mitigationId: string; linkedId: string }> = [];
  const assumptionLinks: Array<{ assumptionId: string; linkedId: string }> = [];

  let aNum = 0;
  let mNum = 0;
  let tNum = 0;

  function walk(node: EvaluatedAttackNode, parentThreatId: string | null): void {
    let currentThreatId = parentThreatId;

    if (node.type === "fact") {
      aNum += 1;
      const id = `a-${String(aNum).padStart(3, "0")}`;
      assumptions.push({ id, numericId: aNum, content: node.label });
      if (parentThreatId) {
        assumptionLinks.push({ assumptionId: id, linkedId: parentThreatId });
      }
    } else if (node.type === "attack") {
      tNum += 1;
      const id = `t-${String(tNum).padStart(3, "0")}`;
      currentThreatId = id;
      const metadata: Array<{ key: string; value: unknown }> = [
        { key: "Priority", value: node.exposed ? "High" : "Low" },
      ];
      if (node.stride.length > 0) {
        metadata.push({ key: "STRIDE", value: node.stride });
      }
      if (node.mitre.length > 0) {
        metadata.push({ key: "MITRE ATT&CK", value: node.mitre.join(", ") });
      }
      threats.push({
        id,
        numericId: tNum,
        threatSource: "an adversary",
        threatAction: node.label,
        threatImpact: root.label,
        statement: `An adversary can ${node.label}, leading to ${root.label}.`,
        status: node.exposed ? "threatIdentified" : "threatResolved",
        metadata,
      });
    } else if (node.type === "mitigation") {
      mNum += 1;
      const id = `m-${String(mNum).padStart(3, "0")}`;
      mitigations.push({
        id,
        numericId: mNum,
        content: `[${node.status.toUpperCase()}] ${node.label}`,
      });
      if (parentThreatId) {
        mitigationLinks.push({ mitigationId: id, linkedId: parentThreatId });
      }
    }

    for (const child of node.children) {
      walk(child, currentThreatId);
    }
  }

  walk(root, null);

  return (
    JSON.stringify(
      {
        schema: 1,
        applicationInfo: {
          name: root.label,
          description: "Exported from Logseq Attack Tree Threat Modeler plugin.",
        },
        assumptions,
        mitigations,
        threats,
        mitigationLinks,
        assumptionLinks,
      },
      null,
      2,
    ) + "\n"
  );
}
