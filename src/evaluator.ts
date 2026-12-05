import type {
  AttackTreeNode,
  EvaluatedAttackNode,
  TreeSummary,
} from "./model.js";

/**
 * Bottom-up Attack-Defense Tree evaluator:
 * - Completed mitigation (`status === "done"`) directly blocks its parent attack/goal.
 * - AND gate: attacker must succeed at EVERY child attack -> breaking any ONE child blocks the node.
 * - OR gate: attacker only needs ONE unmitigated child attack -> node stays exposed until ALL child attacks are blocked.
 * - Leaf attack/goal: exposed unless marked `done` (or directly mitigated).
 */
export function evaluateAttackTree(node: AttackTreeNode): EvaluatedAttackNode {
  const evaluatedChildren = node.children.map((child) => evaluateAttackTree(child));

  if (node.type === "fact") {
    return {
      ...node,
      exposed: false,
      blockedBy: [],
      children: evaluatedChildren,
    };
  }

  if (node.type === "mitigation") {
    return {
      ...node,
      exposed: node.status !== "done",
      blockedBy: node.status === "done" ? [node.label] : [],
      children: evaluatedChildren,
    };
  }

  // Goal or Attack node
  const directCompletedMitigations = evaluatedChildren.filter(
    (c) => c.type === "mitigation" && c.status === "done",
  );
  const childAttacks = evaluatedChildren.filter(
    (c) => c.type === "attack" || c.type === "goal",
  );

  if (directCompletedMitigations.length > 0) {
    return {
      ...node,
      exposed: false,
      blockedBy: directCompletedMitigations.map((m) => m.label),
      children: evaluatedChildren,
    };
  }

  if (node.status === "done") {
    return {
      ...node,
      exposed: false,
      blockedBy: ["Marked done"],
      children: evaluatedChildren,
    };
  }

  if (childAttacks.length === 0) {
    return {
      ...node,
      exposed: true,
      blockedBy: [],
      children: evaluatedChildren,
    };
  }

  if (node.gate === "AND") {
    const blockedChildren = childAttacks.filter((c) => !c.exposed);
    const exposed = blockedChildren.length === 0;
    return {
      ...node,
      exposed,
      blockedBy: blockedChildren.map((c) => `AND link blocked: ${c.label}`),
      children: evaluatedChildren,
    };
  }

  // OR gate
  const anyExposed = childAttacks.some((c) => c.exposed);
  return {
    ...node,
    exposed: anyExposed,
    blockedBy: anyExposed
      ? []
      : childAttacks.map((c) => `Mitigated: ${c.label}`),
    children: evaluatedChildren,
  };
}

export function summarizeAttackTree(root: EvaluatedAttackNode): TreeSummary {
  const summary: TreeSummary = {
    totalNodes: 0,
    goals: 0,
    exposedGoals: 0,
    attacks: 0,
    exposedAttacks: 0,
    mitigations: 0,
    completedMitigations: 0,
    facts: 0,
  };

  function walk(node: EvaluatedAttackNode): void {
    summary.totalNodes += 1;
    if (node.type === "goal") {
      summary.goals += 1;
      if (node.exposed) summary.exposedGoals += 1;
    } else if (node.type === "attack") {
      summary.attacks += 1;
      if (node.exposed) summary.exposedAttacks += 1;
    } else if (node.type === "mitigation") {
      summary.mitigations += 1;
      if (node.status === "done") summary.completedMitigations += 1;
    } else if (node.type === "fact") {
      summary.facts += 1;
    }
    for (const child of node.children) {
      walk(child);
    }
  }

  walk(root);
  return summary;
}
