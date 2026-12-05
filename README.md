# Logseq Attack Tree Threat Modeler (`logseq-attack-tree`)

> Outliner-first **Attack Tree & Threat Modeling** plugin for **Logseq DB** (`supportsDB: true`) with full fallback support for Markdown graphs.

Write threat models at the speed of a Logseq outline — with native Logseq DB tags & properties, automatic `AND` / `OR` path-exposure calculation, hover-only inline SVG diagrams, offline + live **MITRE ATT&CK / ATLAS / CWE / CVE** lookup, and one-click exports to **Deciduous**, **Mermaid**, and **AWS Threat Composer**.

---

## Key Features

- **Native Logseq DB Schema (`supportsDB: true`):**
  Automatically provisions first-class DB Tags (`#AttackGoal`, `#Attack`, `#Mitigation`, `#Fact`, `#MitreTechnique`, `#CVE`) with Tabler icons and typed properties (`gate`, `status`, `stride`, `mitre` as node references).
- **Live Bottom-Up `AND` / `OR` Path Evaluation:**
  - **`AND` gate:** Turns **Blocked** as soon as *any* required child step has a `status: done` mitigation.
  - **`OR` gate:** Stays **Exposed** until *every* viable attack branch is mitigated.
- **Hover-Only Inline SVG Preview (`{{renderer :attack-tree}}`):**
  Renders as a compact status pill (`Attack Tree · EXPOSED (x/y)` or `Attack Tree · BLOCKED`) so your outliner stays clean, and reveals the full XSS-safe SVG diagram + export toolbar only when hovering that block’s text row (click the pill to open the expanded modal).
- **Inline Threat ID Lookup (`/mitre` & `/cve`):**
  - Offline fuzzy search across **30+** curated **MITRE ATT&CK** (Cloud/AWS & Enterprise), **MITRE ATLAS** (AI Agents), and **CWE** weaknesses.
  - Live **CVE.org / OSV.dev** lookup for any `CVE-YYYY-NNNN+` ID.
  - Auto-populates `mitre` + `stride` properties, lazily seeds structured `#MitreTechnique` / `#CVE` DB pages for native `[[` autocomplete & cross-graph backlinks, and supports **`Shift+Enter`** to insert a suggested D3FEND `#Mitigation` child block.
- **Zero Lock-In Exporters:**
  One-click export from any Logseq subtree to:
  - **Deciduous YAML** (`attack-tree-deciduous.yaml`)
  - **Mermaid Flowchart** (`flowchart TD`)
  - **AWS Threat Composer** (`.tc.json`)

---

## How It Works

```mermaid
flowchart LR
    Outline["Logseq DB Outline\n(#AttackGoal, #Attack, #Mitigation, #Fact)"] --> Parser["Parser + Hydrator\n(DB properties & tags)"]
    Lookup["/mitre & /cve Picker\n(ATT&CK · ATLAS · CWE · CVE)"] --> Outline
    Parser --> Eval["AND / OR Evaluator\n(Exposed vs. Blocked)"]
    Eval --> SVG["Hover-Only Inline SVG\n& Modal Preview"]
    Eval --> Exports["Exporters\n(Deciduous YAML · Mermaid · Threat Composer)"]
```

---

## Installation (Logseq DB — Load Unpacked Plugin)

### Prerequisites
- **Node.js `>= 20`** (tested on Node 24)
- **Logseq DB** (0.11+) or Logseq Desktop

### Build & Load Locally
```bash
git clone https://github.com/andylockran/logseq-attack-tree.git
cd logseq-attack-tree
npm ci
npm run build
```

1. Open **Logseq DB** → **Settings** → **Advanced** → enable **Developer mode**.
2. Open **Plugins** (`t p`) → click **Load unpacked plugin**.
3. Select the cloned `logseq-attack-tree` directory.

---

## Quick Start

1. On any page or journal, type **`/attack-tree`** to scaffold a live starter Attack Tree (this automatically initializes the `#AttackGoal`, `#Attack`, `#Mitigation`, `#Fact`, `#MitreTechnique`, and `#CVE` DB tags and property choices).
2. Hover over the goal row to view the live SVG Attack Tree; click the status pill to expand it.
3. On any `#Attack` block, type **`/mitre`** (or **`/cve`**) to search threat IDs by keyword (e.g., `process.env`, `supply chain`, `prompt`, `dns`, `symlink`, `CVE-2026-136998`):
   - **`Enter`** → attaches the ID to `mitre` + `stride` and lazily creates its `#MitreTechnique` / `#CVE` DB page.
   - **`Shift + Enter`** → does the above **and** inserts a child `#Mitigation` pre-filled with the D3FEND countermeasure.
4. Hover the goal row (or right-click any block) to export to **Deciduous YAML**, **Mermaid**, or **AWS Threat Composer JSON**.

---

## Commands & Context Menus

### Slash Commands

| Command | Action |
| :--- | :--- |
| `/attack-tree` | Scaffold a complete starter Attack Tree with `{{renderer :attack-tree}}` |
| `/attack-tree-init-schema` | Explicitly create or refresh Logseq DB tags & property choices |
| `/attack-node` | Tag current block as `#Attack` (`gate: OR`, `status: open`) |
| `/mitigation-node` | Tag current block as `#Mitigation` (`status: open`) |
| `/fact-node` | Tag current block as `#Fact` |
| `/attack-tree-render` | Append `{{renderer :attack-tree}}` to render the current subtree on hover |
| `/mitre` | Open the inline fuzzy lookup picker (MITRE ATT&CK, ATLAS, CWE, CVE) |
| `/cve` | Open the lookup picker pre-filled for live CVE.org / OSV.dev lookup |
| `/attack-tree-seed-mitre` | Bulk-seed all curated `#MitreTechnique` pages for immediate native `[[` autocomplete |
| `/attack-gaps` | Insert a cross-graph query listing open `#Attack` nodes |

### Block Context Menu
Right-click any block to access:
- **Attack Tree: Look Up Threat ID (MITRE / ATLAS / CWE / CVE)**
- **Attack Tree: Preview SVG**
- **Attack Tree: Export Deciduous YAML**
- **Attack Tree: Export Mermaid Flowchart**
- **Attack Tree: Export AWS Threat Composer JSON**

---

## Logseq DB Schema Provisioned

| Tag (Class) | Attached Properties | Purpose |
| :--- | :--- | :--- |
| `#AttackGoal` | `gate`, `status`, `mitre` | Root attacker objective |
| `#Attack` | `gate`, `status`, `stride`, `mitre` | Attack step or sub-path |
| `#Mitigation` | `status`, `mitre` | Defensive control (`status: done` blocks parent) |
| `#Fact` | *(none)* | Baseline architecture fact or assumption |
| `#MitreTechnique` | `framework`, `tactic`, `stride`, `d3fend`, `reference-url` | Structured ATT&CK / ATLAS / CWE reference page |
| `#CVE` | `severity`, `mitre`, `reference-url` | Live-fetched CVE advisory page |

---

## Development

```bash
npm run typecheck   # Strict TypeScript check (tsc --noEmit)
npm test            # Vitest unit tests (parser, AND/OR evaluator, SVG, exporters, lookup)
npm run build       # Production Vite bundle -> dist/
npm run dev         # Watch mode for iterative Logseq plugin development
```

### Project Structure

```text
src/
├── main.ts            # Plugin entry, slash commands, context menus, hover renderer
├── db-schema.ts       # Logseq DB tag/property schema, subtree hydration & lazy page seeding
├── model.ts           # Core Attack Tree & Logseq block TypeScript types
├── parser.ts          # Dual Logseq DB + Markdown subtree parser
├── evaluator.ts       # Formal bottom-up AND/OR Attack-Defense Tree evaluator
├── renderer.ts        # Zero-dependency, XSS-safe hierarchical SVG renderer
├── exporters.ts       # Deciduous YAML, Mermaid flowchart, and AWS Threat Composer exporters
├── threat-catalog.ts  # Offline curated MITRE ATT&CK / ATLAS / CWE catalog & fuzzy search
├── cve-lookup.ts      # Native fetch CVE.org / OSV.dev online lookup
├── picker-ui.ts       # Keyboard-driven Spotlight-style inline threat ID picker
└── styles.ts          # Theme-aware hover popover, modal, and outliner CSS
tests/
├── attack-tree.test.ts
└── threat-lookup.test.ts
```

---

## License

Licensed under the [Apache License 2.0](./LICENSE) — authored by **andylockran**.
