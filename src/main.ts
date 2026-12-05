import "@logseq/libs";
import type { EvaluatedAttackNode } from "./model.js";
import { parseAttackTree } from "./parser.js";
import { evaluateAttackTree, summarizeAttackTree } from "./evaluator.js";
import { renderAttackTreeSvg } from "./renderer.js";
import {
  exportToDeciduousYaml,
  exportToMermaid,
  exportToThreatComposerJson,
} from "./exporters.js";
import {
  applyNodeMetadata,
  ensureAttackTreeDbSchema,
  ensureThreatTechniquePage,
  hydrateBlockSubtree,
  isDbGraph,
} from "./db-schema.js";
import { THREAT_CATALOG } from "./threat-catalog.js";
import { openThreatLookupModal } from "./picker-ui.js";
import { PLUGIN_STYLES } from "./styles.js";

type ExportFormat = "deciduous" | "mermaid" | "threat-composer";

async function evaluateFromBlock(uuid: string): Promise<EvaluatedAttackNode | null> {
  const hydrated = await hydrateBlockSubtree(uuid);
  if (!hydrated) return null;
  return evaluateAttackTree(parseAttackTree(hydrated));
}

async function copyExport(uuid: string, format: ExportFormat): Promise<void> {
  const evaluated = await evaluateFromBlock(uuid);
  if (!evaluated) {
    await logseq.UI.showMsg("Could not load Attack Tree block.", "warning");
    return;
  }

  const output =
    format === "deciduous"
      ? exportToDeciduousYaml(evaluated)
      : format === "mermaid"
        ? exportToMermaid(evaluated)
        : exportToThreatComposerJson(evaluated);

  try {
    await navigator.clipboard.writeText(output);
    await logseq.UI.showMsg(`Copied ${format} export to clipboard.`, "success");
  } catch {
    // Sandboxed iframe clipboard fallback: insert fenced code block under root
    const lang =
      format === "deciduous" ? "yaml" : format === "mermaid" ? "mermaid" : "json";
    await logseq.Editor.insertBlock(
      uuid,
      `\`\`\`${lang}\n${output}\`\`\``,
      { sibling: false },
    );
    await logseq.UI.showMsg(
      `Clipboard restricted — inserted ${format} export as a child code block.`,
      "info",
    );
  }
}

function buildRendererHtml(
  uuid: string,
  evaluated: EvaluatedAttackNode,
  slot: string,
): string {
  const svg = renderAttackTreeSvg(evaluated);
  const summary = summarizeAttackTree(evaluated);
  const badgeClass = evaluated.exposed ? "at-badge-exposed" : "at-badge-blocked";
  const badgeLabel = evaluated.exposed
    ? `Attack Tree · EXPOSED (${summary.exposedAttacks}/${summary.attacks})`
    : `Attack Tree · BLOCKED (${summary.completedMitigations}/${summary.mitigations})`;

  return `
    <span class="at-hover-host" data-slot="${slot}">
      <button
        class="at-badge ${badgeClass}"
        data-on-click="atOpenBlockPreview"
        data-uuid="${uuid}"
        title="Hover this row to preview the Attack Tree SVG · Click to expand"
      >${badgeLabel}</button>
      <div class="at-hover-popover">
        <div class="at-card" data-slot="${slot}">
          <div class="at-toolbar">
            <span class="at-title">Attack Tree · ${evaluated.exposed ? "EXPOSED" : "BLOCKED"}</span>
            <div class="at-actions">
              <button class="at-btn" data-on-click="atExportDeciduous" data-uuid="${uuid}">Deciduous YAML</button>
              <button class="at-btn" data-on-click="atExportMermaid" data-uuid="${uuid}">Mermaid</button>
              <button class="at-btn" data-on-click="atExportThreatComposer" data-uuid="${uuid}">Threat Composer</button>
              <button class="at-btn" data-on-click="atRefreshSlot" data-uuid="${uuid}" data-slot="${slot}">Refresh</button>
            </div>
          </div>
          <div class="at-svg-wrap">${svg}</div>
        </div>
      </div>
    </span>
  `;
}

async function renderIntoSlot(uuid: string, slot: string): Promise<void> {
  const evaluated = await evaluateFromBlock(uuid);
  if (!evaluated) {
    logseq.provideUI({
      key: `attack-tree-${slot}`,
      slot,
      reset: true,
      template: `<div class="at-card"><span class="at-title">Attack Tree: block not found.</span></div>`,
    });
    return;
  }

  logseq.provideUI({
    key: `attack-tree-${slot}`,
    slot,
    reset: true,
    template: buildRendererHtml(uuid, evaluated, slot),
  });
}

async function openPreviewModal(uuid: string): Promise<void> {
  const evaluated = await evaluateFromBlock(uuid);
  if (!evaluated) {
    await logseq.UI.showMsg("Select an Attack Tree block to preview.", "warning");
    return;
  }

  const rootEl = document.getElementById("app");
  if (!rootEl) return;

  rootEl.innerHTML = `
    <div class="at-modal-backdrop" id="at-backdrop">
      <div class="at-modal">
        <div class="at-toolbar" style="margin-bottom:12px;">
          <span class="at-title">Attack Tree Preview — ${evaluated.label}</span>
          <div class="at-actions">
            <button class="at-btn" id="at-m-deciduous">Copy Deciduous YAML</button>
            <button class="at-btn" id="at-m-mermaid">Copy Mermaid</button>
            <button class="at-btn" id="at-m-tc">Copy Threat Composer</button>
            <button class="at-btn" id="at-m-close">Close</button>
          </div>
        </div>
        <div class="at-svg-wrap">${renderAttackTreeSvg(evaluated)}</div>
      </div>
    </div>
  `;

  document.getElementById("at-m-deciduous")?.addEventListener("click", () => {
    void copyExport(uuid, "deciduous");
  });
  document.getElementById("at-m-mermaid")?.addEventListener("click", () => {
    void copyExport(uuid, "mermaid");
  });
  document.getElementById("at-m-tc")?.addEventListener("click", () => {
    void copyExport(uuid, "threat-composer");
  });
  const closeModal = () => logseq.hideMainUI({ restoreEditingCursor: true });
  document.getElementById("at-m-close")?.addEventListener("click", closeModal);
  document.getElementById("at-backdrop")?.addEventListener("click", (evt) => {
    if (evt.target === evt.currentTarget) closeModal();
  });

  logseq.showMainUI({ autoFocus: true });
}

async function scaffoldStarterTree(rootUuid: string): Promise<void> {
  await ensureAttackTreeDbSchema();

  await logseq.Editor.updateBlock(
    rootUuid,
    "Compromise Target Service {{renderer :attack-tree}}",
  );
  await applyNodeMetadata(rootUuid, "goal", { gate: "OR", status: "open" });

  const path1 = await logseq.Editor.insertBlock(
    rootUuid,
    "Supply Chain Credential Theft",
    { sibling: false },
  );
  if (path1) {
    await applyNodeMetadata(path1.uuid, "attack", {
      gate: "AND",
      status: "open",
      stride: ["T", "I"],
      mitre: ["T1195.002", "T1552"],
    });

    const step1 = await logseq.Editor.insertBlock(
      path1.uuid,
      "Compromise floating dependency or 3rd-party kit",
      { sibling: false },
    );
    if (step1) {
      await applyNodeMetadata(step1.uuid, "attack", {
        status: "open",
        mitre: ["T1195.002"],
      });
      const mit1 = await logseq.Editor.insertBlock(
        step1.uuid,
        "Pin dependency to immutable SHA / digest",
        { sibling: false },
      );
      if (mit1) {
        await applyNodeMetadata(mit1.uuid, "mitigation", { status: "open" });
      }
    }

    const step2 = await logseq.Editor.insertBlock(
      path1.uuid,
      "Exfiltrate credentials over unrestricted egress",
      { sibling: false },
    );
    if (step2) {
      await applyNodeMetadata(step2.uuid, "attack", {
        status: "open",
        mitre: ["T1041"],
      });
      const mit2 = await logseq.Editor.insertBlock(
        step2.uuid,
        "Restrict outbound egress / enforce proxy domain allowlist",
        { sibling: false },
      );
      if (mit2) {
        await applyNodeMetadata(mit2.uuid, "mitigation", { status: "done" });
      }
    }
  }

  const fact = await logseq.Editor.insertBlock(
    rootUuid,
    "Baseline assumption: runtime executes with scoped least-privilege identity",
    { sibling: false },
  );
  if (fact) {
    await applyNodeMetadata(fact.uuid, "fact", {});
  }

  await logseq.UI.showMsg("Attack Tree scaffolded!", "success");
}

async function main(): Promise<void> {
  logseq.provideStyle(PLUGIN_STYLES);

  // Inject styles into plugin iframe for modal view
  const styleEl = document.createElement("style");
  styleEl.textContent = PLUGIN_STYLES;
  document.head.appendChild(styleEl);

  if (await isDbGraph()) {
    await ensureAttackTreeDbSchema();
  }

  logseq.provideModel({
    async atOpenBlockPreview(e: { dataset?: { uuid?: string } }) {
      const uuid = e.dataset?.uuid;
      if (uuid) await openPreviewModal(uuid);
    },
    async atExportDeciduous(e: { dataset?: { uuid?: string } }) {
      const uuid = e.dataset?.uuid;
      if (uuid) await copyExport(uuid, "deciduous");
    },
    async atExportMermaid(e: { dataset?: { uuid?: string } }) {
      const uuid = e.dataset?.uuid;
      if (uuid) await copyExport(uuid, "mermaid");
    },
    async atExportThreatComposer(e: { dataset?: { uuid?: string } }) {
      const uuid = e.dataset?.uuid;
      if (uuid) await copyExport(uuid, "threat-composer");
    },
    async atRefreshSlot(e: { dataset?: { uuid?: string; slot?: string } }) {
      const uuid = e.dataset?.uuid;
      const slot = e.dataset?.slot;
      if (uuid && slot) await renderIntoSlot(uuid, slot);
    },
    async atOpenToolbarPreview() {
      const current = await logseq.Editor.getCurrentBlock();
      if (current) {
        await openPreviewModal(current.uuid);
        return;
      }
      const blocks = await logseq.Editor.getCurrentPageBlocksTree();
      if (blocks?.[0]) {
        await openPreviewModal(blocks[0].uuid);
        return;
      }
      await logseq.UI.showMsg("Open a page with an Attack Tree first.", "info");
    },
  });

  // Inline macro renderer: {{renderer :attack-tree}}
  logseq.App.onMacroRendererSlotted(async ({ slot, payload }) => {
    const [type] = payload.arguments;
    if (type !== ":attack-tree") return;
    await renderIntoSlot(payload.uuid, slot);
  });

  // Slash commands
  logseq.Editor.registerSlashCommand("attack-tree", async (e) => {
    await scaffoldStarterTree(e.uuid);
  });

  logseq.Editor.registerSlashCommand("attack-tree-init-schema", async () => {
    const ok = await ensureAttackTreeDbSchema(true);
    await logseq.UI.showMsg(
      ok
        ? "Logseq DB Attack Tree tags & properties initialized."
        : "Not a DB graph (Markdown properties will be used automatically).",
      "info",
    );
  });

  logseq.Editor.registerSlashCommand("attack-node", async (e) => {
    await applyNodeMetadata(e.uuid, "attack", { gate: "OR", status: "open" });
  });

  logseq.Editor.registerSlashCommand("mitigation-node", async (e) => {
    await applyNodeMetadata(e.uuid, "mitigation", { status: "open" });
  });

  logseq.Editor.registerSlashCommand("fact-node", async (e) => {
    await applyNodeMetadata(e.uuid, "fact", {});
  });

  logseq.Editor.registerSlashCommand("attack-tree-render", async () => {
    await logseq.Editor.insertAtEditingCursor(" {{renderer :attack-tree}}");
  });

  logseq.Editor.registerSlashCommand("attack-gaps", async () => {
    const db = await isDbGraph();
    const query = db
      ? "{{query (and (tag [[Attack]]) (property :status \"open\"))}}"
      : "{{query (and (property :type \"attack\") (property :status \"open\"))}}";
    await logseq.Editor.insertAtEditingCursor(query);
  });

  logseq.Editor.registerSlashCommand("mitre", async (e) => {
    openThreatLookupModal(e.uuid);
  });

  logseq.Editor.registerSlashCommand("cve", async (e) => {
    openThreatLookupModal(e.uuid, "CVE-2026-");
  });

  logseq.Editor.registerSlashCommand("attack-tree-seed-mitre", async () => {
    await logseq.UI.showMsg(
      `Seeding ${THREAT_CATALOG.length} #MitreTechnique pages into your graph...`,
      "info",
    );
    for (const entry of THREAT_CATALOG) {
      await ensureThreatTechniquePage(entry);
    }
    await logseq.UI.showMsg(
      `Seeded ${THREAT_CATALOG.length} threat technique pages for native [[ autocomplete!`,
      "success",
    );
  });

  // Block context menus
  logseq.Editor.registerBlockContextMenuItem(
    "Attack Tree: Look Up Threat ID (MITRE / ATLAS / CWE / CVE)",
    async (e) => {
      openThreatLookupModal(e.uuid);
    },
  );
  logseq.Editor.registerBlockContextMenuItem(
    "Attack Tree: Preview SVG",
    async (e) => {
      await openPreviewModal(e.uuid);
    },
  );
  logseq.Editor.registerBlockContextMenuItem(
    "Attack Tree: Export Deciduous YAML",
    async (e) => {
      await copyExport(e.uuid, "deciduous");
    },
  );
  logseq.Editor.registerBlockContextMenuItem(
    "Attack Tree: Export Mermaid Flowchart",
    async (e) => {
      await copyExport(e.uuid, "mermaid");
    },
  );
  logseq.Editor.registerBlockContextMenuItem(
    "Attack Tree: Export AWS Threat Composer JSON",
    async (e) => {
      await copyExport(e.uuid, "threat-composer");
    },
  );

  // Toolbar button
  logseq.App.registerUIItem("toolbar", {
    key: "logseq-attack-tree-toolbar",
    template: `
      <a class="button" data-on-click="atOpenToolbarPreview" title="Preview Attack Tree">
        <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <rect x="8" y="2" width="8" height="4" rx="1"/>
          <path d="M12 6v4m0 0-6 4m6-4 6 4"/>
          <rect x="2" y="14" width="8" height="4" rx="1"/>
          <rect x="14" y="14" width="8" height="4" rx="1"/>
        </svg>
      </a>
    `,
  });

  console.info("[logseq-attack-tree] Plugin ready.");
}

logseq.ready(main).catch(console.error);
