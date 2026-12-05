export type AttackNodeType = "goal" | "attack" | "mitigation" | "fact";
export type GateType = "OR" | "AND";
export type NodeStatus = "open" | "in-progress" | "done" | "accepted";
export type StrideLetter = "S" | "T" | "R" | "I" | "D" | "E";

/**
 * Minimal block shape accepted from Logseq DB or Markdown graphs.
 * Logseq DB populates `title` / `fullTitle` and resolved `properties` / tags,
 * while Markdown graphs populate `content` and inline `key:: value` lines.
 */
export interface RawLogseqBlock {
  uuid: string;
  title?: string;
  fullTitle?: string;
  content?: string;
  properties?: Record<string, unknown>;
  tags?: string[];
  children?: RawLogseqBlock[];
}

export interface AttackTreeNode {
  id: string;
  uuid: string;
  label: string;
  type: AttackNodeType;
  gate: GateType;
  status: NodeStatus;
  stride: StrideLetter[];
  mitre: string[];
  children: AttackTreeNode[];
}

export interface EvaluatedAttackNode extends AttackTreeNode {
  exposed: boolean;
  blockedBy: string[];
  children: EvaluatedAttackNode[];
}

export interface TreeSummary {
  totalNodes: number;
  goals: number;
  exposedGoals: number;
  attacks: number;
  exposedAttacks: number;
  mitigations: number;
  completedMitigations: number;
  facts: number;
}
