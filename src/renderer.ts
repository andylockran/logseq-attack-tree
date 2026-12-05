import type { EvaluatedAttackNode } from "./model.js";
import { summarizeAttackTree } from "./evaluator.js";

interface LayoutNode {
  node: EvaluatedAttackNode;
  x: number;
  y: number;
  width: number;
  height: number;
  subtreeWidth: number;
  children: LayoutNode[];
}

const CARD_WIDTH = 228;
const CARD_HEIGHT = 82;
const H_GAP = 24;
const V_GAP = 54;
const PADDING = 24;

function escapeXml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function wrapText(text: string, maxChars: number, maxLines: number): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let current = "";

  for (const word of words) {
    const candidate = current ? `${current} ${word}` : word;
    if (candidate.length <= maxChars) {
      current = candidate;
    } else {
      if (current) lines.push(current);
      current = word.length > maxChars ? `${word.slice(0, maxChars - 1)}…` : word;
      if (lines.length === maxLines - 1) break;
    }
  }
  if (current && lines.length < maxLines) {
    lines.push(current);
  }
  if (lines.length === maxLines && words.join(" ").length > lines.join(" ").length) {
    const last = lines[maxLines - 1] ?? "";
    lines[maxLines - 1] =
      last.length >= maxChars ? `${last.slice(0, maxChars - 1)}…` : `${last}…`;
  }
  return lines.length > 0 ? lines : ["Untitled"];
}

function measureSubtree(node: EvaluatedAttackNode): LayoutNode {
  const children = node.children.map((c) => measureSubtree(c));
  const childrenTotalWidth =
    children.length === 0
      ? 0
      : children.reduce((acc, c) => acc + c.subtreeWidth, 0) +
        H_GAP * (children.length - 1);

  return {
    node,
    x: 0,
    y: 0,
    width: CARD_WIDTH,
    height: CARD_HEIGHT,
    subtreeWidth: Math.max(CARD_WIDTH, childrenTotalWidth),
    children,
  };
}

function assignCoords(layout: LayoutNode, left: number, top: number): number {
  layout.x = left + (layout.subtreeWidth - layout.width) / 2;
  layout.y = top;

  let maxBottom = layout.y + layout.height;
  if (layout.children.length > 0) {
    const childrenTotal =
      layout.children.reduce((acc, c) => acc + c.subtreeWidth, 0) +
      H_GAP * (layout.children.length - 1);
    let cursor = left + (layout.subtreeWidth - childrenTotal) / 2;
    for (const child of layout.children) {
      const childBottom = assignCoords(child, cursor, top + layout.height + V_GAP);
      if (childBottom > maxBottom) maxBottom = childBottom;
      cursor += child.subtreeWidth + H_GAP;
    }
  }
  return maxBottom;
}

interface Palette {
  bg: string;
  stroke: string;
  badgeBg: string;
  badgeText: string;
  label: string;
  dashed: boolean;
}

function getPalette(node: EvaluatedAttackNode): Palette {
  if (node.type === "goal") {
    return node.exposed
      ? {
          bg: "#451A03",
          stroke: "#F59E0B",
          badgeBg: "#F59E0B",
          badgeText: "#18181B",
          label: "GOAL · EXPOSED",
          dashed: false,
        }
      : {
          bg: "#064E3B",
          stroke: "#10B981",
          badgeBg: "#10B981",
          badgeText: "#052E16",
          label: "GOAL · BLOCKED",
          dashed: false,
        };
  }

  if (node.type === "mitigation") {
    return node.status === "done"
      ? {
          bg: "#064E3B",
          stroke: "#10B981",
          badgeBg: "#10B981",
          badgeText: "#052E16",
          label: "MITIGATION · DONE",
          dashed: false,
        }
      : {
          bg: "#172554",
          stroke: "#3B82F6",
          badgeBg: "#3B82F6",
          badgeText: "#EFF6FF",
          label: `MITIGATION · ${node.status.toUpperCase()}`,
          dashed: true,
        };
  }

  if (node.type === "fact") {
    return {
      bg: "#27272A",
      stroke: "#71717A",
      badgeBg: "#52525B",
      badgeText: "#F4F4F5",
      label: "FACT",
      dashed: false,
    };
  }

  // Attack node
  return node.exposed
    ? {
        bg: "#450A0A",
        stroke: "#EF4444",
        badgeBg: "#EF4444",
        badgeText: "#FEF2F2",
        label: "ATTACK · EXPOSED",
        dashed: false,
      }
    : {
        bg: "#1E293B",
        stroke: "#10B981",
        badgeBg: "#10B981",
        badgeText: "#052E16",
        label: "ATTACK · BLOCKED",
        dashed: false,
      };
}

function renderEdges(layout: LayoutNode, out: string[]): void {
  const parentCenterX = layout.x + layout.width / 2;
  const parentBottomY = layout.y + layout.height;

  const hasAttackChildren = layout.children.some(
    (c) => c.node.type === "attack" || c.node.type === "goal",
  );

  for (const child of layout.children) {
    const childCenterX = child.x + child.width / 2;
    const childTopY = child.y;
    const midY = parentBottomY + V_GAP / 2;

    const isMitigation = child.node.type === "mitigation";
    const stroke = isMitigation
      ? child.node.status === "done"
        ? "#10B981"
        : "#3B82F6"
      : child.node.exposed
        ? "#EF4444"
        : "#64748B";
    const dash = isMitigation && child.node.status !== "done" ? ' stroke-dasharray="5 4"' : "";

    out.push(
      `<path d="M ${parentCenterX} ${parentBottomY} C ${parentCenterX} ${midY}, ${childCenterX} ${midY}, ${childCenterX} ${childTopY}" fill="none" stroke="${stroke}" stroke-width="2"${dash} />`,
    );
    renderEdges(child, out);
  }

  if (hasAttackChildren && layout.children.length > 0) {
    const gateColor = layout.node.gate === "AND" ? "#A855F7" : "#F59E0B";
    out.push(
      `<g transform="translate(${parentCenterX - 18}, ${parentBottomY + 6})">` +
        `<rect width="36" height="18" rx="9" fill="#09090B" stroke="${gateColor}" stroke-width="1.5" />` +
        `<text x="18" y="12.5" text-anchor="middle" font-size="10" font-weight="700" fill="${gateColor}">${layout.node.gate}</text>` +
        `</g>`,
    );
  }
}

function renderCards(layout: LayoutNode, out: string[]): void {
  const palette = getPalette(layout.node);
  const lines = wrapText(layout.node.label, 28, 2);
  const dash = palette.dashed ? ' stroke-dasharray="6 4"' : "";

  const metaParts: string[] = [];
  if (layout.node.stride.length > 0) {
    metaParts.push(`STRIDE:${layout.node.stride.join("")}`);
  }
  if (layout.node.mitre.length > 0) {
    metaParts.push(layout.node.mitre.slice(0, 2).join(" · "));
  }
  const metaText = metaParts.join("  |  ").slice(0, 34);

  out.push(`<g transform="translate(${layout.x}, ${layout.y})" data-uuid="${escapeXml(layout.node.uuid)}">`);
  out.push(
    `<rect width="${layout.width}" height="${layout.height}" rx="10" fill="${palette.bg}" stroke="${palette.stroke}" stroke-width="2"${dash} />`,
  );
  out.push(
    `<rect x="10" y="8" width="${Math.min(layout.width - 20, palette.label.length * 6.5 + 14)}" height="16" rx="4" fill="${palette.badgeBg}" />`,
  );
  out.push(
    `<text x="17" y="19.5" font-size="9" font-weight="700" fill="${palette.badgeText}">${escapeXml(palette.label)}</text>`,
  );

  lines.forEach((line, idx) => {
    out.push(
      `<text x="10" y="${41 + idx * 14}" font-size="12" font-weight="600" fill="#F8FAFC">${escapeXml(line)}</text>`,
    );
  });

  if (metaText) {
    out.push(
      `<text x="10" y="${layout.height - 9}" font-size="9.5" fill="#CBD5E1">${escapeXml(metaText)}</text>`,
    );
  }
  out.push(`</g>`);

  for (const child of layout.children) {
    renderCards(child, out);
  }
}

/**
 * Render an evaluated Attack Tree into a self-contained, XSS-safe SVG string.
 */
export function renderAttackTreeSvg(root: EvaluatedAttackNode): string {
  const layout = measureSubtree(root);
  const headerHeight = 36;
  const maxBottom = assignCoords(layout, PADDING, PADDING + headerHeight);
  const svgWidth = Math.ceil(layout.subtreeWidth + PADDING * 2);
  const svgHeight = Math.ceil(maxBottom + PADDING);

  const summary = summarizeAttackTree(root);
  const statusBanner =
    summary.exposedGoals > 0
      ? `EXPOSED (${summary.exposedAttacks}/${summary.attacks} attacks open · ${summary.completedMitigations}/${summary.mitigations} mitigations done)`
      : `DEFENDED (0 exposed goals · ${summary.completedMitigations}/${summary.mitigations} mitigations done)`;
  const bannerColor = summary.exposedGoals > 0 ? "#FCA5A5" : "#6EE7B7";

  const elements: string[] = [];
  renderEdges(layout, elements);
  renderCards(layout, elements);

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${svgWidth} ${svgHeight}" width="100%" style="max-width:${svgWidth}px;height:auto;background:#09090B;border-radius:12px;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;">`,
    `<text x="${PADDING}" y="${PADDING + 14}" font-size="12" font-weight="700" fill="${bannerColor}">${escapeXml(statusBanner)}</text>`,
    ...elements,
    `</svg>`,
  ].join("\n");
}
