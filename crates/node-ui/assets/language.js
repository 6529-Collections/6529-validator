// Language and direction affect only the page. Only text the page owns
// goes through tr(). The data a validator signs, account names and input
// fields stay as supplied. Each release carries its own language files.
import { languages } from "./language-list.js";

const supported = Object.keys(languages);
const english = "en-US";
const slots = (s) => (s.match(/\{\d+\}/g) || []).sort().join("");
let display = english;
let preference = "auto";
let catalog = new Map();
let request = 0;

export function chooseLanguage(choice, browser) {
  if (supported.includes(choice)) return choice;
  for (const raw of browser || []) {
    if (typeof raw !== "string") continue;
    const tag = raw.toLowerCase();
    const exact = supported.find((l) => l.toLowerCase() === tag);
    if (exact) return exact;
    const base = tag.split("-")[0];
    if (base === "zh") return /-(hant|tw|hk|mo)(-|$)/.test(tag) ? "zh-Hant" : "zh-Hans";
    const related = supported.find((l) => l.split("-")[0] === base);
    if (related) return related;
  }
  return english;
}

// Commit the two files together. A slow answer must never replace a more
// recent choice. An unavailable or mixed release can always show English.
export async function useLanguage(choice, browser, read) {
  const generation = ++request;
  let locale = chooseLanguage(choice, browser);
  let selected = supported.includes(choice) ? choice : "auto";
  const next = new Map();
  if (locale !== english) {
    try {
      const load = (l) => read(`/assets/languages/${l}.json`);
      const [source, target] = await Promise.all([load(english), load(locale)]);
      if (source.revision !== target.revision || !source.revision || source.locale !== english || target.locale !== locale ||
          !Array.isArray(source.words) || !Array.isArray(target.words) || source.words.length !== target.words.length) {
        throw new Error("The language files belong to different releases.");
      }
      source.words.forEach((s, i) => {
        const word = target.words[i];
        if (typeof s === "string" && typeof word === "string" && word.trim() && slots(s) === slots(word)) next.set(s, word);
      });
    } catch (_) {
      locale = english;
      selected = english;
      next.clear();
    }
  }
  if (request !== generation) return false;
  preference = selected;
  display = locale;
  catalog = next;
  return true;
}

export function language() {
  return { locale: display, selected: preference, labels: languages[display] };
}

// Tagged templates look up the sentence with numbered holes. A value can
// contain braces or dollar signs of its own. Insert it exactly once, after
// looking up the label. No part of a value is ever used as a lookup key.
const literalParts = ["$fake6529", "127.0.0.1", "config.toml", "6529.io"];
function translatedLine(text) {
  const source = Array.isArray(text) ? text.reduce((line, chunk, i) => line + "{" + (i - 1) + "}" + chunk) : text;
  let translated = catalog.get(source.trim());
  if (!translated && !Array.isArray(text)) {
    for (const literal of literalParts) {
      if (!source.includes(literal)) continue;
      const line = catalog.get(source.trim().replace(literal, "{0}"));
      if (line) {
        translated = line.replace("{0}", () => literal);
        break;
      }
    }
  }
  return translated ? source.replace(/\S(?:[\s\S]*\S)?/, () => translated) : source;
}

export function tr(text, ...values) {
  if (typeof text !== "string" && !(Array.isArray(text) && Array.isArray(text.raw))) return text;
  const line = translatedLine(text);
  return Array.isArray(text) ? line.replace(/\{(\d+)\}/g, (_, i) => String(values[i])) : line;
}

// Interpolate a link or a literal command without reading or rebuilding
// its contents. A translation can reorder these nodes but never add one.
export function parts(text, ...values) {
  return translatedLine(text).split(/\{(\d+)\}/).map((chunk, i) => i % 2 ? values[chunk] : chunk);
}

// The flag sits under a native control so keyboard, touch and assistive
// technology all use the platform picker. Each option names the language.
export function languagePicker(h, s, change) {
  const { locale, selected, labels } = language();
  const options = supported.slice().sort((a, b) => languages[a].name.localeCompare(languages[b].name, "en", { sensitivity: "base" }));
  const item = (tag, name) => h("option", { value: tag, selected: tag === selected, lang: tag === "auto" ? locale : tag, dir: "auto" }, name);
  return h("label.langpick", { title: labels.label + " · " + labels.name },
    s("svg", { viewBox: "0 0 24 16", "aria-hidden": "true" }, s("use", { href: "/assets/language-flags.svg#" + locale })),
    h("select#language", { "aria-label": labels.label, onchange: (ev) => change(ev.currentTarget.value) },
      item("auto", selected === "auto" ? labels.automatic + " · " + labels.name : labels.automatic),
      options.map((tag) => item(tag, languages[tag].name))));
}

export function languageWarning(h, change) {
  if (display.startsWith("en-")) return null;
  const labels = languages[display];
  return h("details.langnote", { "data-key": "translation-warning" },
    h("summary", labels.title),
    h("div", h("span", labels.warning), " ", h("button.linkbtn", { type: "button", onclick: () => change(english) }, labels.english)));
}
