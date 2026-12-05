import {
  searchThreatCatalog,
  type ThreatCatalogEntry,
} from "./threat-catalog.js";
import { lookupCveOnline, normalizeCveId } from "./cve-lookup.js";
import { attachCveToBlock, attachThreatEntryToBlock } from "./db-schema.js";

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/**
 * Opens a keyboard-driven Spotlight-style inline threat ID lookup modal
 * supporting offline MITRE ATT&CK / ATLAS / CWE fuzzy search AND live CVE lookup.
 */
export function openThreatLookupModal(
  blockUuid: string,
  initialQuery = "",
): void {
  const rootEl = document.getElementById("app");
  if (!rootEl) return;

  let activeIndex = 0;
  let currentResults: ThreatCatalogEntry[] = searchThreatCatalog(initialQuery);

  const closeModal = () => {
    logseq.hideMainUI({ restoreEditingCursor: true });
  };

  rootEl.innerHTML = `
    <div class="at-modal-backdrop" id="at-picker-backdrop">
      <div class="at-modal at-picker-modal" role="dialog" aria-label="Look up Threat ID">
        <div class="at-toolbar" style="margin-bottom:10px;">
          <span class="at-title">Inline Threat ID Lookup · MITRE ATT&amp;CK / ATLAS / CWE / CVE</span>
          <button class="at-btn" id="at-picker-close">Esc</button>
        </div>
        <input
          id="at-picker-input"
          class="at-search-input"
          type="text"
          placeholder="Search keyword or ID (e.g. supply chain, process.env, prompt, T1552, CWE-863, CVE-2026-136998)..."
          value="${escapeHtml(initialQuery)}"
          autocomplete="off"
        />
        <div class="at-picker-hints">
          <span><strong>↑/↓</strong> navigate</span>
          <span><strong>Enter</strong> attach ID + create DB page</span>
          <span><strong>Shift+Enter</strong> attach + add D3FEND mitigation</span>
        </div>
        <div id="at-picker-status" class="at-picker-status"></div>
        <div id="at-picker-list" class="at-picker-list"></div>
      </div>
    </div>
  `;

  const inputEl = document.getElementById("at-picker-input") as HTMLInputElement | null;
  const listEl = document.getElementById("at-picker-list");
  const statusEl = document.getElementById("at-picker-status");

  async function selectEntry(
    entry: ThreatCatalogEntry,
    addSuggestedMitigation: boolean,
  ): Promise<void> {
    if (statusEl) {
      statusEl.textContent = `Attaching ${entry.id}...`;
    }
    try {
      await attachThreatEntryToBlock(blockUuid, entry, {
        appendInlineLink: true,
        addSuggestedMitigation,
      });
      closeModal();
      await logseq.UI.showMsg(
        addSuggestedMitigation
          ? `Linked [[${entry.id}]] + added D3FEND mitigation.`
          : `Linked [[${entry.id}]] (${entry.name}) to block.`,
        "success",
      );
    } catch (error) {
      if (statusEl) {
        statusEl.textContent = `Error: ${error instanceof Error ? error.message : String(error)}`;
      }
    }
  }

  async function selectLiveCve(cveId: string): Promise<void> {
    if (statusEl) {
      statusEl.textContent = `Fetching ${cveId} from CVE.org / OSV.dev...`;
    }
    try {
      const result = await lookupCveOnline(cveId);
      await attachCveToBlock(blockUuid, result);
      closeModal();
      await logseq.UI.showMsg(
        `Created [[${result.id}]] DB page and linked to block.`,
        "success",
      );
    } catch (error) {
      if (statusEl) {
        statusEl.textContent =
          error instanceof Error ? error.message : String(error);
      }
    }
  }

  function renderList(): void {
    if (!listEl || !inputEl) return;
    const query = inputEl.value.trim();
    const detectedCve = normalizeCveId(query);
    currentResults = searchThreatCatalog(query, 12);

    const rows: string[] = [];

    if (detectedCve) {
      rows.push(`
        <div class="at-picker-item at-picker-cve" data-cve="${escapeHtml(detectedCve)}">
          <div class="at-picker-item-head">
            <span class="at-pill at-pill-cve">LIVE CVE</span>
            <strong>${escapeHtml(detectedCve)}</strong>
            <span class="at-picker-tactic">Fetch from CVE.org / OSV.dev &amp; create #CVE DB page</span>
          </div>
        </div>
      `);
    }

    if (currentResults.length === 0 && !detectedCve) {
      rows.push(
        `<div class="at-picker-empty">No matching techniques. Try keywords like <code>npm</code>, <code>iam</code>, <code>prompt</code>, <code>dns</code>, <code>symlink</code>, or a full <code>CVE-YYYY-NNNN</code> ID.</div>`,
      );
    } else {
      if (activeIndex >= currentResults.length) {
        activeIndex = Math.max(0, currentResults.length - 1);
      }
      currentResults.forEach((entry, idx) => {
        const activeClass = idx === activeIndex ? " at-picker-item-active" : "";
        const pillClass =
          entry.framework === "MITRE ATLAS"
            ? "at-pill-atlas"
            : entry.framework === "CWE"
              ? "at-pill-cwe"
              : "at-pill-attack";
        rows.push(`
          <div class="at-picker-item${activeClass}" data-idx="${idx}">
            <div class="at-picker-item-head">
              <span class="at-pill ${pillClass}">${escapeHtml(entry.id)}</span>
              <strong>${escapeHtml(entry.name)}</strong>
              <span class="at-picker-tactic">${escapeHtml(entry.framework)} · ${escapeHtml(entry.tactic)} · STRIDE:${escapeHtml(entry.stride.join(""))}</span>
            </div>
            <div class="at-picker-summary">${escapeHtml(entry.summary)}</div>
            <div class="at-picker-d3fend">D3FEND hint: ${escapeHtml(entry.d3fendHint)}</div>
          </div>
        `);
      });
    }

    listEl.innerHTML = rows.join("");

    listEl.querySelectorAll<HTMLElement>("[data-cve]").forEach((el) => {
      el.addEventListener("click", () => {
        const cve = el.dataset.cve;
        if (cve) void selectLiveCve(cve);
      });
    });

    listEl.querySelectorAll<HTMLElement>("[data-idx]").forEach((el) => {
      el.addEventListener("click", (evt) => {
        const idx = Number(el.dataset.idx);
        const entry = currentResults[idx];
        if (entry) {
          void selectEntry(entry, (evt as MouseEvent).shiftKey);
        }
      });
      el.addEventListener("mouseenter", () => {
        activeIndex = Number(el.dataset.idx);
        listEl
          .querySelectorAll(".at-picker-item-active")
          .forEach((n) => n.classList.remove("at-picker-item-active"));
        el.classList.add("at-picker-item-active");
      });
    });
  }

  inputEl?.addEventListener("input", () => {
    activeIndex = 0;
    if (statusEl) statusEl.textContent = "";
    renderList();
  });

  inputEl?.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape") {
      evt.preventDefault();
      closeModal();
      return;
    }
    if (evt.key === "ArrowDown") {
      evt.preventDefault();
      if (currentResults.length > 0) {
        activeIndex = (activeIndex + 1) % currentResults.length;
        renderList();
      }
      return;
    }
    if (evt.key === "ArrowUp") {
      evt.preventDefault();
      if (currentResults.length > 0) {
        activeIndex = (activeIndex - 1 + currentResults.length) % currentResults.length;
        renderList();
      }
      return;
    }
    if (evt.key === "Enter") {
      evt.preventDefault();
      const detectedCve = normalizeCveId(inputEl.value);
      if (detectedCve && currentResults.length === 0) {
        void selectLiveCve(detectedCve);
        return;
      }
      const selected = currentResults[activeIndex];
      if (selected) {
        void selectEntry(selected, evt.shiftKey);
      } else if (detectedCve) {
        void selectLiveCve(detectedCve);
      }
    }
  });

  document.getElementById("at-picker-close")?.addEventListener("click", closeModal);
  document.getElementById("at-picker-backdrop")?.addEventListener("click", (evt) => {
    if (evt.target === evt.currentTarget) closeModal();
  });

  renderList();
  logseq.showMainUI({ autoFocus: true });
  setTimeout(() => {
    inputEl?.focus();
    inputEl?.select();
  }, 30);
}
