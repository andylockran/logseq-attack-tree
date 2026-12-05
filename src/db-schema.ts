import type { BlockEntity, BlockUUIDTuple } from "@logseq/libs/dist/LSPlugin.user.js";
import type { AttackNodeType, RawLogseqBlock } from "./model.js";
import type { ThreatCatalogEntry } from "./threat-catalog.js";
import type { CveLookupResult } from "./cve-lookup.js";

export const DB_TAGS: Record<AttackNodeType, string> = {
  goal: "AttackGoal",
  attack: "Attack",
  mitigation: "Mitigation",
  fact: "Fact",
};

export const THREAT_REF_TAGS = {
  technique: "MitreTechnique",
  cve: "CVE",
} as const;

const TAG_ICONS: Record<AttackNodeType, string> = {
  goal: "target",
  attack: "alert-triangle",
  mitigation: "shield-check",
  fact: "info-circle",
};

let schemaInitialized = false;

export async function isDbGraph(): Promise<boolean> {
  try {
    return Boolean(await logseq.App.checkCurrentIsDbGraph());
  } catch {
    return false;
  }
}

/**
 * Idempotently creates native Logseq DB tags (classes) and typed properties
 * with choices so Attack Tree nodes behave as first-class DB entities.
 */
export async function ensureAttackTreeDbSchema(force = false): Promise<boolean> {
  if (!(await isDbGraph())) return false;
  if (schemaInitialized && !force) return true;

  try {
    await logseq.Editor.upsertProperty("gate", {
      type: "default",
      cardinality: "one",
      public: true,
    });
    await logseq.Editor.upsertProperty("status", {
      type: "default",
      cardinality: "one",
      public: true,
    });
    await logseq.Editor.upsertProperty("stride", {
      type: "default",
      cardinality: "many",
      public: true,
    });
    await logseq.Editor.upsertProperty("mitre", {
      type: "node",
      cardinality: "many",
      public: true,
    });
    await logseq.Editor.upsertProperty("framework", {
      type: "default",
      cardinality: "one",
      public: true,
    });
    await logseq.Editor.upsertProperty("tactic", {
      type: "default",
      cardinality: "one",
      public: true,
    });
    await logseq.Editor.upsertProperty("d3fend", {
      type: "default",
      cardinality: "one",
      public: true,
    });
    await logseq.Editor.upsertProperty("severity", {
      type: "default",
      cardinality: "one",
      public: true,
    });
    await logseq.Editor.upsertProperty("reference-url", {
      type: "url",
      cardinality: "one",
      public: true,
    });

    try {
      await logseq.Editor.addPropertyValueChoices("gate", ["OR", "AND"]);
      await logseq.Editor.addPropertyValueChoices("status", [
        "open",
        "in-progress",
        "done",
        "accepted",
      ]);
      await logseq.Editor.addPropertyValueChoices("stride", [
        "S",
        "T",
        "R",
        "I",
        "D",
        "E",
      ]);
    } catch {
      // Older DB builds may ignore choice updates if already populated.
    }

    const tagPropsMap: Record<AttackNodeType, string[]> = {
      goal: ["gate", "status", "mitre"],
      attack: ["gate", "status", "stride", "mitre"],
      mitigation: ["status", "mitre"],
      fact: [],
    };

    for (const [nodeType, tagName] of Object.entries(DB_TAGS) as Array<
      [AttackNodeType, string]
    >) {
      let tag = await logseq.Editor.getTag(tagName);
      if (!tag) {
        tag = await logseq.Editor.createTag(tagName);
      }
      if (tag) {
        try {
          await logseq.Editor.setBlockIcon(
            tag.uuid,
            "tabler-icon",
            TAG_ICONS[nodeType],
          );
        } catch {
          // Non-fatal if icon setting is unsupported in current build.
        }
        for (const prop of tagPropsMap[nodeType]) {
          try {
            await logseq.Editor.addTagProperty(tag.uuid, prop);
          } catch {
            // Property may already be attached to tag.
          }
        }
      }
    }

    const refTagDefs: Array<{ name: string; icon: string; props: string[] }> = [
      {
        name: THREAT_REF_TAGS.technique,
        icon: "shield",
        props: ["framework", "tactic", "stride", "d3fend", "reference-url"],
      },
      {
        name: THREAT_REF_TAGS.cve,
        icon: "alert-octagon",
        props: ["severity", "mitre", "reference-url"],
      },
    ];

    for (const def of refTagDefs) {
      let tag = await logseq.Editor.getTag(def.name);
      if (!tag) {
        tag = await logseq.Editor.createTag(def.name);
      }
      if (tag) {
        try {
          await logseq.Editor.setBlockIcon(tag.uuid, "tabler-icon", def.icon);
        } catch {
          // Non-fatal
        }
        for (const prop of def.props) {
          try {
            await logseq.Editor.addTagProperty(tag.uuid, prop);
          } catch {
            // Already attached
          }
        }
      }
    }

    schemaInitialized = true;
    return true;
  } catch (error) {
    console.error("[logseq-attack-tree] Failed to ensure DB schema:", error);
    return false;
  }
}

export async function applyNodeMetadata(
  blockUuid: string,
  nodeType: AttackNodeType,
  props: Record<string, string | string[]>,
): Promise<void> {
  const db = await isDbGraph();
  if (db) {
    await ensureAttackTreeDbSchema();
    const tagName = DB_TAGS[nodeType];
    const tag = await logseq.Editor.getTag(tagName);
    await logseq.Editor.addBlockTag(blockUuid, tag?.uuid ?? tagName);
    for (const [key, value] of Object.entries(props)) {
      await logseq.Editor.upsertBlockProperty(blockUuid, key, value);
    }
    return;
  }

  // Markdown graph fallback
  await logseq.Editor.upsertBlockProperty(blockUuid, "type", nodeType);
  for (const [key, value] of Object.entries(props)) {
    const formatted = Array.isArray(value) ? value.join(", ") : value;
    await logseq.Editor.upsertBlockProperty(blockUuid, key, formatted);
  }
}

function isBlockEntity(item: BlockEntity | BlockUUIDTuple): item is BlockEntity {
  return !Array.isArray(item) && typeof item === "object" && item !== null && "uuid" in item;
}

function extractTagsFromDbProperties(
  props: Record<string, unknown> | null | undefined,
): string[] {
  if (!props) return [];
  const raw =
    props["tags"] ??
    props[":block/tags"] ??
    props["block/tags"];
  if (!raw) return [];
  const list = Array.isArray(raw) ? raw : [raw];
  const names: string[] = [];
  for (const item of list) {
    if (typeof item === "string") {
      names.push(item);
    } else if (item && typeof item === "object") {
      const rec = item as Record<string, unknown>;
      const name = rec.title ?? rec.name ?? rec.originalName;
      if (typeof name === "string") names.push(name);
    }
  }
  return names;
}

/**
 * Recursively hydrates a Logseq block subtree into `RawLogseqBlock`, resolving
 * DB-stored properties and tags via `getBlockProperties` so both Logseq DB
 * and Markdown graphs parse identically.
 */
export async function hydrateBlockSubtree(
  uuid: string,
): Promise<RawLogseqBlock | null> {
  const root = await logseq.Editor.getBlock(uuid, { includeChildren: true });
  if (!root) return null;
  const db = await isDbGraph();

  async function convert(entity: BlockEntity): Promise<RawLogseqBlock> {
    let resolvedProps: Record<string, unknown> = { ...(entity.properties ?? {}) };
    if (db) {
      try {
        const fetched = await logseq.Editor.getBlockProperties(entity.uuid);
        if (fetched) {
          resolvedProps = { ...resolvedProps, ...fetched };
        }
      } catch {
        // Fallback to inline entity.properties
      }
    }

    const tags = extractTagsFromDbProperties(resolvedProps);
    const children: RawLogseqBlock[] = [];

    for (const child of entity.children ?? []) {
      if (isBlockEntity(child)) {
        children.push(await convert(child));
      } else if (Array.isArray(child) && typeof child[1] === "string") {
        const fetchedChild = await logseq.Editor.getBlock(child[1], {
          includeChildren: true,
        });
        if (fetchedChild) {
          children.push(await convert(fetchedChild));
        }
      }
    }

    return {
      uuid: entity.uuid,
      title: entity.title,
      fullTitle: entity.fullTitle,
      content: entity.content,
      properties: resolvedProps,
      tags,
      children,
    };
  }

  return convert(root);
}

function normalizeExistingList(value: unknown): string[] {
  if (value == null) return [];
  if (Array.isArray(value)) {
    return value.flatMap((v) => normalizeExistingList(v));
  }
  if (typeof value === "object") {
    const rec = value as Record<string, unknown>;
    const name = rec.title ?? rec.name ?? rec.originalName;
    return typeof name === "string" ? [name] : [];
  }
  return String(value)
    .split(/[,\n]/)
    .map((s) => s.replace(/^\[\[|\]\]$/g, "").trim())
    .filter(Boolean);
}

/**
 * Lazily creates (or enriches) a structured Logseq DB page for a MITRE ATT&CK,
 * MITRE ATLAS, or CWE technique so native `[[` autocomplete & backlinks work.
 */
export async function ensureThreatTechniquePage(
  entry: ThreatCatalogEntry,
): Promise<void> {
  const db = await isDbGraph();
  if (db) {
    await ensureAttackTreeDbSchema();
  }

  let page = await logseq.Editor.getPage(entry.id);
  const createdNew = !page;
  if (!page) {
    page = await logseq.Editor.createPage(
      entry.id,
      {},
      { redirect: false, createFirstBlock: false },
    );
  }
  if (!page) return;

  if (db) {
    const tag = await logseq.Editor.getTag(THREAT_REF_TAGS.technique);
    await logseq.Editor.addBlockTag(page.uuid, tag?.uuid ?? THREAT_REF_TAGS.technique);
    await logseq.Editor.upsertBlockProperty(page.uuid, "framework", entry.framework);
    await logseq.Editor.upsertBlockProperty(page.uuid, "tactic", entry.tactic);
    await logseq.Editor.upsertBlockProperty(page.uuid, "stride", entry.stride);
    await logseq.Editor.upsertBlockProperty(page.uuid, "d3fend", entry.d3fendHint);
    await logseq.Editor.upsertBlockProperty(page.uuid, "reference-url", entry.url);
  }

  if (createdNew) {
    await logseq.Editor.appendBlockInPage(
      page.name,
      `**${entry.id} — ${entry.name}** (${entry.framework} · ${entry.tactic})`,
    );
    await logseq.Editor.appendBlockInPage(page.name, `Summary: ${entry.summary}`);
    await logseq.Editor.appendBlockInPage(
      page.name,
      `Recommended Mitigation (D3FEND): ${entry.d3fendHint}`,
    );
    await logseq.Editor.appendBlockInPage(page.name, `Reference: ${entry.url}`);
  }
}

/**
 * Lazily creates (or enriches) a structured Logseq DB page for a live CVE lookup.
 */
export async function ensureCvePage(cve: CveLookupResult): Promise<void> {
  const db = await isDbGraph();
  if (db) {
    await ensureAttackTreeDbSchema();
  }

  let page = await logseq.Editor.getPage(cve.id);
  const createdNew = !page;
  if (!page) {
    page = await logseq.Editor.createPage(
      cve.id,
      {},
      { redirect: false, createFirstBlock: false },
    );
  }
  if (!page) return;

  if (db) {
    const tag = await logseq.Editor.getTag(THREAT_REF_TAGS.cve);
    await logseq.Editor.addBlockTag(page.uuid, tag?.uuid ?? THREAT_REF_TAGS.cve);
    if (cve.severity) {
      await logseq.Editor.upsertBlockProperty(page.uuid, "severity", cve.severity);
    }
    if (cve.cwes.length > 0) {
      await logseq.Editor.upsertBlockProperty(page.uuid, "mitre", cve.cwes);
    }
    await logseq.Editor.upsertBlockProperty(page.uuid, "reference-url", cve.sourceUrl);
  }

  if (createdNew) {
    const header = cve.severity ? `**${cve.id}** (${cve.severity})` : `**${cve.id}**`;
    await logseq.Editor.appendBlockInPage(page.name, `${header}: ${cve.summary}`);
    if (cve.cwes.length > 0) {
      await logseq.Editor.appendBlockInPage(
        page.name,
        `Weaknesses: ${cve.cwes.map((c) => `[[${c}]]`).join(", ")}`,
      );
    }
    await logseq.Editor.appendBlockInPage(page.name, `Advisory: ${cve.sourceUrl}`);
    for (const ref of cve.references) {
      await logseq.Editor.appendBlockInPage(page.name, `Ref: ${ref}`);
    }
  }
}

export interface AttachThreatOptions {
  addSuggestedMitigation?: boolean;
  appendInlineLink?: boolean;
}

/**
 * Attaches a ThreatCatalogEntry to a block: lazily seeds the `#MitreTechnique`
 * DB page, merges `mitre` and `stride` properties, optionally appends `[[ID]]`
 * inline, and optionally creates a child `#Mitigation` pre-filled with D3FEND advice.
 */
export async function attachThreatEntryToBlock(
  blockUuid: string,
  entry: ThreatCatalogEntry,
  options: AttachThreatOptions = {},
): Promise<void> {
  await ensureThreatTechniquePage(entry);

  const db = await isDbGraph();
  const existingProps =
    (await logseq.Editor.getBlockProperties(blockUuid)) ?? {};

  const nextMitre = [...new Set([...normalizeExistingList(existingProps["mitre"]), entry.id])];
  const nextStride = [
    ...new Set([...normalizeExistingList(existingProps["stride"]), ...entry.stride]),
  ];

  await logseq.Editor.upsertBlockProperty(
    blockUuid,
    "mitre",
    db ? nextMitre : nextMitre.map((id) => `[[${id}]]`).join(", "),
  );
  if (nextStride.length > 0) {
    await logseq.Editor.upsertBlockProperty(
      blockUuid,
      "stride",
      db ? nextStride : nextStride.join(", "),
    );
  }

  if (options.appendInlineLink) {
    const block = await logseq.Editor.getBlock(blockUuid);
    const currentText = block?.title ?? block?.content ?? "";
    if (block && !currentText.includes(entry.id)) {
      const updated = `${currentText.trimEnd()} [[${entry.id}]]`.trim();
      await logseq.Editor.updateBlock(blockUuid, updated);
    }
  }

  if (options.addSuggestedMitigation) {
    const child = await logseq.Editor.insertBlock(blockUuid, entry.d3fendHint, {
      sibling: false,
    });
    if (child) {
      await applyNodeMetadata(child.uuid, "mitigation", {
        status: "open",
        mitre: db ? [entry.id] : `[[${entry.id}]]`,
      });
    }
  }
}

/**
 * Attaches a live CVE lookup to a block, lazily creating the `#CVE` DB page
 * and linking the CVE (plus any associated CWEs) into the block's `mitre` property.
 */
export async function attachCveToBlock(
  blockUuid: string,
  cve: CveLookupResult,
): Promise<void> {
  await ensureCvePage(cve);

  const db = await isDbGraph();
  const existingProps =
    (await logseq.Editor.getBlockProperties(blockUuid)) ?? {};
  const nextRefs = [
    ...new Set([...normalizeExistingList(existingProps["mitre"]), cve.id, ...cve.cwes]),
  ];

  await logseq.Editor.upsertBlockProperty(
    blockUuid,
    "mitre",
    db ? nextRefs : nextRefs.map((id) => `[[${id}]]`).join(", "),
  );

  const block = await logseq.Editor.getBlock(blockUuid);
  const currentText = block?.title ?? block?.content ?? "";
  if (block && !currentText.includes(cve.id)) {
    const updated = `${currentText.trimEnd()} [[${cve.id}]]`.trim();
    await logseq.Editor.updateBlock(blockUuid, updated);
  }
}
