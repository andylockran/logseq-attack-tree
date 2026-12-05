export const PLUGIN_STYLES = `
/* Inline hover trigger & floating Attack Tree popover */
.at-hover-host {
  position: relative;
  display: inline-flex;
  align-items: center;
  vertical-align: middle;
  margin-left: 6px;
}

.at-badge {
  appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  line-height: 1.4;
  cursor: pointer;
  border: 1px solid transparent;
  transition: transform 120ms ease, box-shadow 120ms ease;
}

.at-badge:hover {
  transform: translateY(-1px);
  box-shadow: 0 2px 8px rgba(0, 0, 0, 0.35);
}

.at-badge-exposed {
  background: rgba(127, 29, 29, 0.9);
  border-color: #EF4444;
  color: #FECACA;
}

.at-badge-blocked {
  background: rgba(6, 78, 59, 0.9);
  border-color: #10B981;
  color: #D1FAE5;
}

.at-hover-popover {
  display: none;
  position: absolute;
  top: calc(100% + 8px);
  left: 0;
  z-index: 9999;
  width: max-content;
  min-width: 480px;
  max-width: min(920px, 86vw);
  box-shadow: 0 20px 50px rgba(0, 0, 0, 0.65);
  border-radius: 10px;
}

/* Invisible hover bridge so moving from text row into popover keeps it open */
.at-hover-popover::before {
  content: "";
  position: absolute;
  top: -12px;
  left: 0;
  right: 0;
  height: 12px;
}

/* Prevent Logseq row containers from clipping the hover popover */
.block-main-container:has(.at-hover-host),
.block-content-wrapper:has(.at-hover-host),
.block-content:has(.at-hover-host),
.ls-block > .flex-row:has(.at-hover-host) {
  overflow: visible !important;
}

/* Elevate only the hovered block row above sibling rows */
.ls-block:has(> .flex-row:hover .at-hover-host),
.ls-block:has(.block-main-container:hover .at-hover-host),
.ls-block:has(.at-hover-host:hover) {
  position: relative;
  z-index: 50;
}

/* Reveal the rendered Attack Tree SVG ONLY when hovering its own text row or popover */
.block-main-container:has(.at-hover-host):hover .at-hover-popover,
.ls-block > .flex-row:has(.at-hover-host):hover .at-hover-popover,
.block-content-wrapper:has(.at-hover-host):hover .at-hover-popover,
.at-hover-host:hover .at-hover-popover {
  display: block;
}

.at-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px;
  margin: 0;
  border-radius: 10px;
  border: 1px solid var(--ls-border-color, #27272A);
  background: var(--ls-secondary-background-color, #111113);
}

.at-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.at-title {
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.02em;
  color: var(--ls-primary-text-color, #F4F4F5);
}

.at-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.at-btn {
  appearance: none;
  border: 1px solid var(--ls-border-color, #3F3F46);
  background: var(--ls-primary-background-color, #18181B);
  color: var(--ls-primary-text-color, #E4E4E7);
  border-radius: 6px;
  padding: 4px 9px;
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
}

.at-btn:hover {
  border-color: #F59E0B;
  color: #F59E0B;
}

.at-svg-wrap {
  overflow-x: auto;
  border-radius: 8px;
}

.at-modal-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.72);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 999;
  padding: 24px;
}

.at-modal {
  width: min(1080px, 94vw);
  max-height: 88vh;
  overflow: auto;
  background: var(--ls-primary-background-color, #09090B);
  color: var(--ls-primary-text-color, #F4F4F5);
  border: 1px solid var(--ls-border-color, #3F3F46);
  border-radius: 14px;
  padding: 18px;
  box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
}

/* Subtle outliner visual cues for Attack Tree tags */
.ls-block[data-refs-self*="attackgoal"] > .flex-row {
  border-left: 3px solid #F59E0B;
  padding-left: 6px;
}

.ls-block[data-refs-self*='"attack"'] > .flex-row {
  border-left: 3px solid #EF4444;
  padding-left: 6px;
}

.ls-block[data-refs-self*="mitigation"] > .flex-row {
  border-left: 3px solid #10B981;
  padding-left: 6px;
}

.ls-block[data-refs-self*="fact"] > .flex-row {
  border-left: 3px solid #71717A;
  padding-left: 6px;
}

/* Inline Threat ID Picker Modal */
.at-picker-modal {
  width: min(760px, 94vw);
}

.at-search-input {
  width: 100%;
  box-sizing: border-box;
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid #3F3F46;
  background: #18181B;
  color: #F4F4F5;
  font-size: 13px;
  outline: none;
}

.at-search-input:focus {
  border-color: #F59E0B;
}

.at-picker-hints {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  margin: 8px 2px 10px;
  font-size: 11px;
  color: #A1A1AA;
}

.at-picker-status {
  font-size: 11px;
  color: #FBBF24;
  min-height: 16px;
  margin-bottom: 6px;
}

.at-picker-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 55vh;
  overflow-y: auto;
}

.at-picker-item {
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid #27272A;
  background: #111113;
  cursor: pointer;
}

.at-picker-item-active,
.at-picker-item:hover {
  border-color: #F59E0B;
  background: #1C1917;
}

.at-picker-cve {
  border-color: #EF4444;
  background: #2A0E0E;
}

.at-picker-item-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  color: #F8FAFC;
}

.at-picker-tactic {
  font-size: 11px;
  color: #94A3B8;
  margin-left: auto;
}

.at-picker-summary {
  margin-top: 4px;
  font-size: 12px;
  color: #D4D4D8;
}

.at-picker-d3fend {
  margin-top: 4px;
  font-size: 11px;
  color: #6EE7B7;
}

.at-pill {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
}

.at-pill-attack {
  background: #7F1D1D;
  color: #FECACA;
}

.at-pill-atlas {
  background: #4C1D95;
  color: #DDD6FE;
}

.at-pill-cwe {
  background: #1E3A8A;
  color: #BFDBFE;
}

.at-pill-cve {
  background: #991B1B;
  color: #FEE2E2;
}

.at-picker-empty {
  padding: 18px;
  text-align: center;
  font-size: 12px;
  color: #A1A1AA;
}
`;
