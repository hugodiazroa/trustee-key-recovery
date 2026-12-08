"use strict";

const PAGES = {
  shamir: {
    title: "Shamir secret sharing",
    lede: "The master key is split into three signed shares, one for each trusted contact. " +
          "Any two rebuild it. One alone reveals nothing.",
  },
  pgp: {
    title: "Nested PGP encryption",
    lede: "The master key is encrypted in layers, and each trusted contact holds one recovery key. " +
          "Any two can remove both layers. One alone can’t.",
  },
};

const KIND_NAMES = {
  "pgp-public-key": "public key",
  "pgp-private-key": "private key",
  "pgp-message": "PGP message",
};

const FIELD_NAMES = {
  backup_id: "Backup ID",
  contact_fpr: "Contact fingerprint",
  package_id: "Package ID",
  sha256: "SHA-256",
  x: "x",
  y: "y (hex)",
  candidate_key: "Candidate key K′",
  slope: "Slope a",
};

const name = location.pathname.split("/")[1];
const $ = (id) => document.getElementById(id);
let showingTemplate = false;  // no results: a null is a field to fill in, not a result

/* ---------- helpers ---------- */

// Everything from the JSON goes through here as text, never as HTML.
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}

const isObject = (v) => v !== null && typeof v === "object";
// Only plain words: "int.from_bytes(…)" and "f(x)" stay as they are.
const capitalize = (s) => (/^[a-z]+(?=[\s,:]|$)/.test(s) ? s.charAt(0).toUpperCase() + s.slice(1) : s);
const fieldName = (key) => FIELD_NAMES[key] ?? capitalize(key.replaceAll("_", " "));

function isLong(text) {
  const lines = text.trimEnd().split("\n");
  return lines.length > 3 || lines.some((line) => line.length > 100);
}

// "SECTION 1 - Setup" -> "Setup", "ADVERSARY 1 - A curious…" -> "Adversary 1: A curious…"
function sectionTitle(title) {
  return title.replace(/^SECTION \d+ - /, "").replace(/^ADVERSARY (\d+)(?: \(optional\))? - /, "Adversary $1: ");
}

// Set fingerprints, hashes and IDs in monospace inside a sentence.
function prose(text) {
  const code = /([0-9A-F]{4}(?: [0-9A-F]{4}){9}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|\b[0-9a-f]{32,}\b)/;
  return text.split(code).map((part, i) => (i % 2 ? el("code", {}, part) : part));
}

/* ---------- values ---------- */

function copyButton(text) {
  const button = el("button", { class: "copy", type: "button" }, "Copy");
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Copied";
    } catch {
      button.textContent = "Copy failed";
    }
    setTimeout(() => { button.textContent = "Copy"; }, 1500);
  });
  return button;
}

function tags(label, { kind, note, server }) {
  const out = [];
  if (KIND_NAMES[kind] && !label.toLowerCase().includes(KIND_NAMES[kind])) out.push(el("span", { class: `tag ${kind}` }, KIND_NAMES[kind]));
  if (note) out.push(el("span", { class: "note" }, note));
  if (server) out.push(el("span", { class: "tag server" }, "sent to server"));
  return out;
}

// One labelled value: empty, short (always visible), long (collapsible) or nested.
function field(label, value, meta = {}) {
  const head = [el("span", { class: "label" }, label), ...tags(label, meta)];

  if (isObject(value)) {
    const entries = Array.isArray(value)
      ? value.map((v, i) => [isObject(v) && v.label ? capitalize(v.label) : `${i + 1}`, v])
      : Object.entries(value).filter(([key]) => key !== "label").map(([key, v]) => [fieldName(key), v]);
    // A list with one plain value needs no numbering.
    if (Array.isArray(value) && value.length === 1 && !isObject(value[0])) return field(label, value[0], meta);
    return el("div", { class: "field nested" },
      el("div", { class: "head" }, ...head),
      el("div", { class: "fields" }, ...entries.map(([key, v]) => field(key, v, { kind: armorKind(v) }))));
  }

  if (value === null && showingTemplate) {
    return el("div", { class: "field" },
      el("div", { class: "head" }, ...head),
      el("div", { class: "empty" }, el("span", { class: "sr-only" }, "Empty")));
  }

  const text = value === null ? "none" : typeof value === "boolean" ? (value ? "yes" : "no") : String(value);
  if (!isLong(text)) {
    return el("div", { class: "field" },
      el("div", { class: "head" }, ...head),
      el("div", { class: "short" }, text.trimEnd()));
  }
  return el("details", { class: `field long ${meta.kind ?? ""}` },
    el("summary", {}, ...head, el("span", { class: "size" }, `${text.length.toLocaleString("en")} characters`)),
    el("div", { class: "full" }, copyButton(text), el("pre", { tabindex: "0" }, text.trimEnd())));
}

function armorKind(value) {
  const match = typeof value === "string" && value.match(/^-----BEGIN PGP (PUBLIC KEY|PRIVATE KEY|MESSAGE)/);
  return match ? `pgp-${match[1].toLowerCase().replace(" ", "-")}` : undefined;
}

/* ---------- the tree ---------- */

const STATUS = { ok: "OK", rejected: "Rejected", fail: "Stopped" };

function renderNode(node) {
  switch (node.type) {
    case "substep":
      return el("section", { class: "substep" }, el("h4", {}, ...prose(capitalize(node.title))), ...node.children.map(renderNode));
    case "value":
      return field(capitalize(node.label), node.value,
        { kind: node.kind, note: node.note, server: node.posted_to_server });
    case "check": {
      const [state, word] = checkState(node.passed);
      return el("p", { class: `check ${state}` }, el("strong", {}, word), " ", node.description);
    }
    case "message":
      if (node.text === null) {
        return el("div", { class: "message empty" }, el("span", { class: "sr-only" }, "Empty"));
      }
      return el("p", { class: `message ${node.status}` },
        STATUS[node.status] ? el("span", { class: "word" }, STATUS[node.status]) : null,
        el("span", {}, ...prose(capitalize(node.text))),
        node.posted_to_server ? el("span", { class: "tag server" }, "sent to server") : null);
    default:
      throw new Error(`unknown node type ${node.type}`);
  }
}

function checkState(passed) {
  if (passed === null) return ["none", "Not run"];
  return passed ? ["pass", "Passed"] : ["failed", "Failed"];
}

function renderStep(step, id, isOpen) {
  const checks = step.children.filter((c) => c.type === "check");
  const passed = checks.filter((c) => c.passed).length;
  let badge = null;
  if (checks.length) {
    const state = checks[0].passed === null ? "none" : passed === checks.length ? "pass" : "failed";
    const result = { none: "not run", pass: "passed", failed: "failed" }[state];
    const count = state === "failed" ? checks.length - passed : checks.length;
    badge = el("span", { class: `badge ${state}` }, `${count} ${count === 1 ? "check" : "checks"} ${result}`);
  }
  const details = el("details", { class: "step", id },
    el("summary", {}, el("h3", {}, capitalize(step.title)), badge),
    el("div", { class: "body" }, ...step.children.map(renderNode)));
  details.open = isOpen;
  return details;
}

function openStep(id) {
  const step = $(id);
  step.open = true;
  step.scrollIntoView({ block: "start" });
  step.querySelector("summary").focus({ preventScroll: true });
}

// One mark per check, grouped by section. Each one leads to its step.
function renderStrip(sections) {
  $("strip").replaceChildren(...sections.map((section) => {
    const marks = section.children.flatMap((step, i) =>
      step.children.filter((c) => c.type === "check").map((check) => {
        const [state, word] = checkState(check.passed);
        const text = `${word}: ${check.description}`;
        return el("button", {
          class: `mark ${state}`, type: "button", title: text, "aria-label": text,
          onclick: () => openStep(`${section.id}-${i}`),
        });
      }));
    return marks.length
      ? el("div", { class: "group", role: "group", "aria-label": `Checks: ${sectionTitle(section.title)}` }, ...marks)
      : null;
  }).filter(Boolean));
}

function render({ data, empty, error }) {
  const firstTime = !document.querySelector(".step");
  const open = new Set([...document.querySelectorAll(".step[open]")].map((s) => s.id));
  const { summary, sections } = data;
  showingTemplate = empty;

  if (empty) {
    $("status").textContent = "No results yet. Run the simulation to fill in the fields.";
  } else {
    const when = new Date(data.generated_at).toLocaleString("en", { dateStyle: "medium", timeStyle: "short" });
    const scope = data.scenario === "all" ? "" : ` (only the “${data.scenario}” scenario)`;
    $("status").replaceChildren(
      el("strong", {}, `${summary.passed} of ${summary.total} checks passed`), ` in the run of ${when}${scope}`);
  }
  $("error").hidden = !error;
  $("error").textContent = error ?? "";

  renderStrip(sections);
  $("contents").replaceChildren(...sections.map((s) =>
    el("a", { href: `#${s.id}` }, sectionTitle(s.title))));
  $("sections").replaceChildren(...sections.map((section, s) =>
    el("section", { class: "part", id: section.id },
      el("h2", {}, sectionTitle(section.title)),
      ...section.children.map((step, i) => {
        const id = `${section.id}-${i}`;
        return renderStep(step, id, firstTime ? s === 0 && i === 0 : open.has(id));
      }))));
}

/* ---------- loading and running ---------- */

function setRunning(running) {
  $("run").disabled = running;
  $("run").textContent = running ? "Running…" : "Run simulation";
  $("sections").classList.toggle("stale", running);
  if (running) $("status").textContent = "Running the simulation. This takes a few seconds.";
}

function showError(message) {
  $("error").textContent = message;
  $("error").hidden = false;
}

const OFFLINE = "Can’t reach the server. Check that web/server.py is still running, then try again.";

// Show the stored results; if a run is in progress (started in another tab), wait for it.
async function load() {
  try {
    for (;;) {
      const body = await (await fetch(`/api/${name}`)).json();
      if (!body.running) {
        render(body);
        break;
      }
      if (!document.querySelector(".step")) render(body);
      setRunning(true);
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  } catch (e) {
    console.error(e);
    $("status").textContent = "The results could not be loaded.";
    showError(OFFLINE);
  }
  setRunning(false);
}

async function run() {
  setRunning(true);
  $("error").hidden = true;
  try {
    const response = await fetch(`/api/${name}/run`, { method: "POST" });
    if (response.status === 409) return load();
    if (!response.ok) throw new Error(`the server answered ${response.status}`);
    render(await response.json());
  } catch (e) {
    console.error(e);
    $("status").textContent = "The simulation did not finish.";
    showError(OFFLINE);
  }
  setRunning(false);
}

$("title").textContent = PAGES[name].title;
$("lede").textContent = PAGES[name].lede;
document.title = `${PAGES[name].title} · Trustee key recovery`;
document.querySelector(`.tabs a[href="/${name}"]`).setAttribute("aria-current", "page");
$("run").addEventListener("click", run);
for (const [id, open] of [["open-all", true], ["close-all", false]]) {
  $(id).addEventListener("click", () => document.querySelectorAll(".step").forEach((s) => { s.open = open; }));
}
load().then(() => {
  // The sections did not exist yet when the browser looked for the #section in the address.
  if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
});
