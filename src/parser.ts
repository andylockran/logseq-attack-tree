import type {
  AttackNodeType,
  AttackTreeNode,
  GateType,
  NodeStatus,
  RawLogseqBlock,
  StrideLetter,
} from "./model.js";

const VALID_STRIDE = new Set<StrideLetter>(["S", "T", "R", "I", "D", "E"]);

const TAG_TO_TYPE: Record<string, AttackNodeType> = {
  attackgoal: "goal",
  "attack-goal": "goal",
  goal: "goal",
  attack: "attack",
  threat: "attack",
  mitigation: "mitigation",
  control: "mitigation",
  fact: "fact",
  assumption: "fact",
};

const MITRE_REGEX = /\b(?:T\d{4}(?:\.\d{3})?|AML\.T\d{4}(?:\.\d{3})?|CVE-\d{4}-\d{4,7})\b/gi;
const INLINE_PROP_REGEX = /^\s*([a-zA-Z0-9_-]+)::\s*(.+?)\s*$/;
const RENDERER_MACRO_REGEX = /\{\{renderer\s+:attack-tree[^}]*\}\}/gi;
const HASH_TAG_REGEX = /#(?:\[\[([^\]]+)\]\]|([A-Za-z0-9_-]+))/g;

function normalizeKey(key: string): string {
  return key.trim().toLowerCase().replace(/^:+/, "").replace(/^user\.property\//, "");
}

function toStringList(value: unknown): string[] {
  if (value == null) return [];
  if (Array.isArray(value)) {
    return value.flatMap((v) => toStringList(v));
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const candidate = obj.title ?? obj.name ?? obj.originalName ?? obj.ident;
    return candidate ? toStringList(candidate) : [];
  }
  return String(value)
    .split(/[,\n]/)
    .map((s) => s.replace(/^\[\[|\]\]$/g, "").trim())
    .filter(Boolean);
}

function extractInlineProperties(rawText: string): {
  cleanLines: string[];
  props: Record<string, string>;
} {
  const props: Record<string, string> = {};
  const cleanLines: string[] = [];

  for (const line of rawText.split(/\r?\n/)) {
    const match = INLINE_PROP_REGEX.exec(line);
    if (match && match[1] && match[2]) {
      props[normalizeKey(match[1])] = match[2].trim();
    } else {
      cleanLines.push(line);
    }
  }
  return { cleanLines, props };
}

function extractTagsFromText(text: string): string[] {
  const tags: string[] = [];
  for (const match of text.matchAll(HASH_TAG_REGEX)) {
    const tag = match[1] ?? match[2];
    if (tag) tags.push(tag.trim());
  }
  return tags;
}

function mergeProperties(
  block: RawLogseqBlock,
  inlineProps: Record<string, string>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...inlineProps };
  if (block.properties) {
    for (const [k, v] of Object.entries(block.properties)) {
      merged[normalizeKey(k)] = v;
    }
  }
  return merged;
}

function inferNodeType(
  label: string,
  props: Record<string, unknown>,
  tags: string[],
  isRoot: boolean,
): AttackNodeType {
  // 1. Explicit property (`attack-type` or `type`)
  const explicit = toStringList(props["attack-type"] ?? props["type"] ?? props["node-type"])[0];
  if (explicit) {
    const mapped = TAG_TO_TYPE[explicit.toLowerCase()];
    if (mapped) return mapped;
  }

  // 2. Logseq DB tags or inline #tags
  for (const rawTag of tags) {
    const mapped = TAG_TO_TYPE[rawTag.toLowerCase()];
    if (mapped) return mapped;
  }

  // 3. Explicit text prefixes
  if (/^\s*goal\s*:/i.test(label)) return "goal";
  if (/^\s*(?:mitigation|control)\s*:/i.test(label)) return "mitigation";
  if (/^\s*(?:fact|assumption)\s*:/i.test(label)) return "fact";
  if (/^\s*(?:attack|threat)\s*:/i.test(label)) return "attack";

  return isRoot ? "goal" : "attack";
}

function inferGate(label: string, props: Record<string, unknown>): GateType {
  const raw = toStringList(props["gate"] ?? props["attack-gate"])[0]?.toUpperCase();
  if (raw === "AND") return "AND";
  if (raw === "OR") return "OR";
  if (/^\s*\[AND\]/i.test(label)) return "AND";
  return "OR";
}

function inferStatus(label: string, props: Record<string, unknown>): NodeStatus {
  const raw = toStringList(props["status"] ?? props["attack-status"])[0]?.toLowerCase();
  if (raw === "done" || raw === "mitigated" || raw === "closed" || raw === "fixed") {
    return "done";
  }
  if (raw === "in-progress" || raw === "doing" || raw === "wip") {
    return "in-progress";
  }
  if (raw === "accepted" || raw === "waived") {
    return "accepted";
  }
  if (/^\s*(?:DONE|\[DONE\]|\[EXISTING\])\b/i.test(label)) return "done";
  if (/^\s*(?:DOING|\[WIP\])\b/i.test(label)) return "in-progress";
  return "open";
}

function extractStride(props: Record<string, unknown>): StrideLetter[] {
  const rawItems = toStringList(props["stride"]);
  const result: StrideLetter[] = [];
  for (const item of rawItems) {
    const upper = item.toUpperCase();
    const first = upper[0] as StrideLetter | undefined;
    if (first && VALID_STRIDE.has(first) && !result.includes(first)) {
      result.push(first);
    }
  }
  return result;
}

function extractMitre(label: string, props: Record<string, unknown>): string[] {
  const ids = new Set<string>();
  for (const entry of toStringList(props["mitre"] ?? props["attack-mitre"])) {
    for (const match of entry.matchAll(MITRE_REGEX)) {
      ids.add(match[0].toUpperCase());
    }
    if (!MITRE_REGEX.test(entry) && entry.length > 0) {
      ids.add(entry);
    }
  }
  for (const match of label.matchAll(MITRE_REGEX)) {
    ids.add(match[0].toUpperCase());
  }
  return [...ids];
}

function cleanDisplayLabel(rawLines: string[]): string {
  const joined = rawLines
    .join(" ")
    .replace(RENDERER_MACRO_REGEX, "")
    .replace(HASH_TAG_REGEX, (full, bracketed: string | undefined, bare: string | undefined) => {
      const tag = (bracketed ?? bare ?? "").toLowerCase();
      return TAG_TO_TYPE[tag] ? "" : full;
    })
    .replace(/^\s*(?:TODO|DOING|DONE|LATER|NOW)\s+/i, "")
    .replace(/^\s*(?:\[(?:AND|OR|DONE|TODO|EXISTING|MITIGATION)\]\s*)+/i, "")
    .replace(/^\s*(?:GOAL|ATTACK|THREAT|MITIGATION|CONTROL|FACT|ASSUMPTION)\s*:\s*/i, "")
    .replace(/\s+/g, " ")
    .trim();

  return joined || "Untitled node";
}

function makeStableId(label: string, uuid: string, usedIds: Set<string>): string {
  const slug = label
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 36);
  const base = slug || `node_${uuid.slice(0, 8)}`;
  if (!usedIds.has(base)) {
    usedIds.add(base);
    return base;
  }
  let suffix = 2;
  while (usedIds.has(`${base}_${suffix}`)) {
    suffix += 1;
  }
  const unique = `${base}_${suffix}`;
  usedIds.add(unique);
  return unique;
}

function parseNode(
  block: RawLogseqBlock,
  isRoot: boolean,
  usedIds: Set<string>,
): AttackTreeNode | null {
  const rawText = block.content ?? block.fullTitle ?? block.title ?? "";
  const { cleanLines, props: inlineProps } = extractInlineProperties(rawText);
  const mergedProps = mergeProperties(block, inlineProps);

  const textTags = extractTagsFromText(rawText);
  const propTags = toStringList(mergedProps["tags"]);
  const allTags = [...(block.tags ?? []), ...propTags, ...textTags];

  const strippedText = cleanLines.join(" ").replace(RENDERER_MACRO_REGEX, "").trim();
  const isPureMacroWrapper =
    strippedText.length === 0 &&
    RENDERER_MACRO_REGEX.test(rawText) &&
    (block.children?.length ?? 0) === 1;

  if (isPureMacroWrapper && block.children?.[0]) {
    return parseNode(block.children[0], isRoot, usedIds);
  }

  const label = cleanDisplayLabel(cleanLines);
  const type = inferNodeType(strippedText, mergedProps, allTags, isRoot);
  const gate = inferGate(strippedText, mergedProps);
  const status = inferStatus(strippedText, mergedProps);
  const stride = extractStride(mergedProps);
  const mitre = extractMitre(rawText, mergedProps);

  const children: AttackTreeNode[] = [];
  for (const child of block.children ?? []) {
    const parsed = parseNode(child, false, usedIds);
    if (parsed) {
      children.push(parsed);
    }
  }

  return {
    id: makeStableId(label, block.uuid, usedIds),
    uuid: block.uuid,
    label,
    type,
    gate,
    status,
    stride,
    mitre,
    children,
  };
}

/**
 * Parse a Logseq block subtree (DB or Markdown graph) into a typed AttackTreeNode.
 */
export function parseAttackTree(rootBlock: RawLogseqBlock): AttackTreeNode {
  const usedIds = new Set<string>();
  const parsed = parseNode(rootBlock, true, usedIds);
  if (!parsed) {
    return {
      id: "empty_goal",
      uuid: rootBlock.uuid,
      label: "Empty Attack Tree",
      type: "goal",
      gate: "OR",
      status: "open",
      stride: [],
      mitre: [],
      children: [],
    };
  }
  return parsed;
}
