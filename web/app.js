const state = { text: "", artist: "", title: "", fileType: "all", page: 1, pageSize: 20 };

const SVG_NS = "http://www.w3.org/2000/svg";
const DEBOUNCE_MS = 250;

const el = (id) => document.getElementById(id);
const tbody = el("results-tbody");
const emptyState = el("empty-state");
const errorBox = el("error-message");
const summary = el("results-summary");
const pageLabel = el("pagination-label");
const prevBtn = el("prev-page-btn");
const nextBtn = el("next-page-btn");
const clearBtn = el("clear-filters-btn");
const filterChips = el("active-filter-chips");
const typeChips = Array.from(document.querySelectorAll(".filetype-chip"));

let requestId = 0;
let indexTotal = null;
let lastTotal = null;
let debounceTimer = null;

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(1)} MB`;
}

function formatLabel(fileType) {
  return fileType === "musicxml" ? "XML" : fileType.toUpperCase();
}

function node(tag, className, child) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (typeof child === "string") {
    item.textContent = child;
  } else if (child) {
    item.appendChild(child);
  }
  return item;
}

function icon(id, size) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", `icon icon-${size}`);
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(SVG_NS, "use");
  use.setAttribute("href", `#${id}`);
  svg.appendChild(use);
  return svg;
}

function searchParams() {
  const params = new URLSearchParams();
  const text = state.text.trim();
  const artist = state.artist.trim();
  const title = state.title.trim();
  if (text) params.set("text", text);
  if (artist) params.set("artist", artist);
  if (title) params.set("title", title);
  if (state.fileType !== "all") params.set("file_type", state.fileType);
  params.set("page", state.page);
  params.set("page_size", state.pageSize);
  return params;
}

function renderRow(file) {
  const tr = document.createElement("tr");
  const head = node("div", "score-head");

  head.appendChild(node("span", "score-title", file.Title || file.FileName));
  if (file.IsUploaded) {
    const badge = node("span", "uploaded");
    badge.title = "Uploaded";
    badge.setAttribute("role", "img");
    badge.setAttribute("aria-label", "Uploaded");
    badge.appendChild(icon("i-drive-folder-upload", 16));
    head.appendChild(badge);
  }

  const cell = node("div", "cell");
  cell.appendChild(head);
  if (file.Title) {
    cell.appendChild(node("span", "score-file", file.FileName));
  }
  tr.appendChild(node("td", "", cell));

  tr.appendChild(node("td", "artist", file.Artist || "\u2014"));
  tr.appendChild(node("td", "", node("span", "format", formatLabel(file.FileType))));
  tr.appendChild(node("td", "size num", formatBytes(file.FileSize)));

  const link = node("a", "icon-btn");
  link.href = `/api/v1/files/${file.ID}`;
  link.setAttribute("aria-label", `Download ${file.FileName}`);
  link.appendChild(icon("i-download", 18));
  tr.appendChild(node("td", "act", link));

  return tr;
}

function renderTypeChips() {
  for (const chip of typeChips) {
    const active = chip.dataset.filetype === state.fileType;
    chip.classList.toggle("is-active", active);
    chip.setAttribute("aria-pressed", String(active));
  }
}

function renderFilterChips() {
  const chips = [];
  for (const key of ["artist", "title"]) {
    const value = state[key].trim();
    if (!value) continue;
    const remove = node("button", "chip-remove");
    remove.type = "button";
    remove.setAttribute("aria-label", `Remove ${key}: ${value}`);
    remove.appendChild(icon("i-close", 12));
    remove.addEventListener("click", () => {
      state[key] = "";
      el(`filter-${key}-input`).value = "";
      state.page = 1;
      refreshControls();
      search();
    });
    const chip = node("span", "chip chip-filter", `${key}: ${value}`);
    chip.appendChild(remove);
    chips.push(chip);
  }
  filterChips.replaceChildren(...chips);
}

function hasFilters() {
  return Boolean(state.text.trim() || state.artist.trim() || state.title.trim() || state.fileType !== "all");
}

function refreshControls() {
  renderTypeChips();
  renderFilterChips();
  clearBtn.hidden = !hasFilters();
}

function renderSummary(total) {
  lastTotal = total;
  summary.textContent = indexTotal === null
    ? `Showing ${total} indexed files`
    : `Showing ${total} of ${indexTotal} indexed files`;
}

function renderPager(page, totalPages) {
  pageLabel.textContent = `Page ${page} of ${totalPages}`;
  prevBtn.disabled = page <= 1;
  nextBtn.disabled = page >= totalPages;
}

function render(data) {
  tbody.replaceChildren(...(data.results || []).map(renderRow));
  emptyState.hidden = data.total > 0;
  renderSummary(data.total);
  if (data.total === 0) {
    renderPager(1, 1);
  } else {
    renderPager(data.page, data.total_pages);
  }
}

function showError(message) {
  errorBox.textContent = `Search failed: ${message}`;
  errorBox.hidden = false;
  tbody.replaceChildren();
  emptyState.hidden = true;
  summary.textContent = "Search failed";
  renderPager(1, 1);
}

async function search() {
  const id = ++requestId;
  try {
    const res = await fetch(`/api/v1/search?${searchParams()}`);
    if (id !== requestId) return;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (id !== requestId) return;
    errorBox.hidden = true;
    render(data);
  } catch (err) {
    if (id === requestId) showError(err.message);
  }
}

function queueSearch() {
  state.page = 1;
  refreshControls();
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(search, DEBOUNCE_MS);
}

async function loadStats() {
  const badge = el("total-indexed-badge");
  try {
    const res = await fetch("/api/v1/stats");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const stats = await res.json();
    indexTotal = stats.total_files;
    badge.textContent = `${indexTotal} indexed files`;
    badge.hidden = false;
    if (lastTotal !== null) renderSummary(lastTotal);
  } catch (err) {
    badge.hidden = true;
  }
}

function resetAll() {
  clearTimeout(debounceTimer);
  state.text = "";
  state.artist = "";
  state.title = "";
  state.fileType = "all";
  state.page = 1;
  el("search-text-input").value = "";
  el("filter-artist-input").value = "";
  el("filter-title-input").value = "";
  refreshControls();
  search();
}

el("search-form").addEventListener("submit", (e) => {
  e.preventDefault();
  clearTimeout(debounceTimer);
  state.text = el("search-text-input").value;
  state.page = 1;
  refreshControls();
  search();
});

el("search-text-input").addEventListener("input", (e) => {
  state.text = e.target.value;
  queueSearch();
});

el("filter-artist-input").addEventListener("input", (e) => {
  state.artist = e.target.value;
  queueSearch();
});

el("filter-title-input").addEventListener("input", (e) => {
  state.title = e.target.value;
  queueSearch();
});

for (const chip of typeChips) {
  chip.addEventListener("click", () => {
    state.fileType = chip.dataset.filetype;
    state.page = 1;
    refreshControls();
    search();
  });
}

const panel = el("refinements-panel");
const toggleBtn = el("toggle-refinements-btn");
toggleBtn.addEventListener("click", () => {
  panel.hidden = !panel.hidden;
  toggleBtn.setAttribute("aria-expanded", String(!panel.hidden));
});

el("page-size-select").addEventListener("change", (e) => {
  state.pageSize = Number(e.target.value);
  state.page = 1;
  search();
});

prevBtn.addEventListener("click", () => {
  state.page -= 1;
  search();
});

nextBtn.addEventListener("click", () => {
  state.page += 1;
  search();
});

clearBtn.addEventListener("click", resetAll);
el("empty-reset-btn").addEventListener("click", resetAll);

refreshControls();
loadStats();
search();
