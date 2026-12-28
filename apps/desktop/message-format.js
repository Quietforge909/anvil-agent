"use strict";

const chatMath = [
  {
    name: "displayMath",
    level: "block",
    opener: /(?:^|\n) {0,3}(?=\$\$|\\\[)/,
    patterns: [
      /^ {0,3}\$\$([\s\S]+?)\$\$[ \t]*(?:\r?\n|$)/,
      /^ {0,3}\\\[([\s\S]+?)\\\][ \t]*(?:\r?\n|$)/,
    ],
  },
  {
    name: "inlineMath",
    level: "inline",
    opener: /\$(?![\s$])|\\\(/,
    patterns: [
      /^\$(?![\s$])((?:\\.|[^$\r\n])+?)(?<!\s)\$(?![\d$])/,
      /^\\\(([^\r\n]+?)\\\)/,
    ],
  },
];

function escapeMessageHtml(value) {
  return value.replace(/[&<>]/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[char]);
}

function createChatMarkdown() {
  if (typeof globalThis.marked?.Marked !== "function" ||
      typeof globalThis.DOMPurify?.sanitize !== "function") return null;

  return new globalThis.marked.Marked({
    gfm: true,
    breaks: true,
    renderer: {
      html({ raw }) { return escapeMessageHtml(raw); },
      image({ text }) { return escapeMessageHtml(text); },
    },
    extensions: chatMath.map(({ name, level, opener, patterns }) => ({
      name,
      level,
      start(source) {
        const match = opener.exec(source);
        if (match) return match.index + (match[0].startsWith("\n") ? 1 : 0);
      },
      tokenizer(source) {
        for (const pattern of patterns) {
          const match = pattern.exec(source);
          if (match) return { type: name, raw: match[0], text: match[1].trim() };
        }
      },
      renderer({ raw, text }) {
        const katex = globalThis.katex;
        if (typeof katex?.renderToString !== "function" || text.length > 12000) {
          return escapeMessageHtml(raw);
        }
        try {
          return katex.renderToString(text, {
            displayMode: level === "block",
            output: "mathml",
            trust: false,
            maxSize: 20,
          });
        } catch {
          return escapeMessageHtml(raw);
        }
      },
    })),
  });
}

const chatMarkdown = createChatMarkdown();
const assistantUpdateDisclosure = new Map();

function renderMessageTime(createdMs, role = "assistant") {
  if (!Number.isFinite(createdMs) || createdMs <= 0) return null;
  const date = new Date(createdMs);
  if (!Number.isFinite(date.getTime())) return null;
  const full = date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "long" });
  const label = `${date.getHours() % 12 || 12}:${String(date.getMinutes()).padStart(2, "0")} ${date.getHours() < 12 ? "AM" : "PM"}`;
  const time = document.createElement("time");
  time.className = "message-time";
  time.dateTime = date.toISOString();
  time.title = `${role === "user" ? "Sent" : "Response started"} · ${full}`;
  time.setAttribute("aria-label", time.title);
  const ns = "http://www.w3.org/2000/svg";
  const pixels = document.createElementNS(ns, "svg");
  pixels.setAttribute("aria-hidden", "true");
  pixels.setAttribute("focusable", "false");
  pixels.setAttribute("shape-rendering", "crispEdges");
  const rows = ["0011100", "0100010", "1001001", "1001101", "1000001", "0100010", "0011100"];
  rows.forEach((row, y) => [...row].forEach((bit, x) => {
    if (bit !== "1") return;
    const pixel = document.createElementNS(ns, "rect");
    for (const [key, value] of Object.entries({ x, y, width: 1, height: 1 })) {
      pixel.setAttribute(key, value);
    }
    pixels.append(pixel);
  }));
  pixels.setAttribute("viewBox", "0 0 7 7");
  const text = document.createElement("span");
  text.textContent = label;
  time.append(pixels, text);
  return time;
}

function renderAssistantUpdate(item) {
  const message = document.createElement("article");
  message.className = "message assistant-copy assistant-update";
  const disclosure = document.createElement("details");
  disclosure.className = "assistant-update-disclosure";
  const heading = document.createElement("summary");
  const label = document.createElement("span");
  label.textContent = "Work update";
  heading.append(label);
  const timestamp = renderMessageTime(item.created_ms, item.role);
  if (timestamp) heading.append(timestamp);
  disclosure.append(heading);
  let loaded = false;
  const load = () => {
    if (!disclosure.open || loaded) return;
    // Markdown/code rendering is deferred until expanded, rather than parsing
    // every old progress response during initial history load and paging.
    const expanded = renderChatMessage({...item,presentation:"response",attachments:[],captures:[]});
    for (const child of [...expanded.children]) {
      if (!child.classList.contains("message-time")) disclosure.append(child);
    }
    loaded = true;
  };
  disclosure.open = assistantUpdateDisclosure.get(item.id) === true;
  disclosure.addEventListener("toggle", () => {
    assistantUpdateDisclosure.set(item.id, disclosure.open);
    load();
  });
  load();
  message.append(disclosure);
  if (item.attachments?.length) message.append(renderAttachmentCards(item.attachments,item.chat_id ?? currentChat()?.hostId));
  if (item.captures?.length) message.append(renderCaptureGroup({...item,chat_id:item.chat_id ?? currentChat()?.hostId}));
  return message;
}

function renderChatMessage(item) {
  if (item.role === "work") return renderChatWork(item);
  if (item.role === "captures") return renderCaptureGroup(item);
  if (item.role === "compaction") return renderCompactionMessage(item);
  if (item.role === "assistant" && item.presentation === "work_update") return renderAssistantUpdate(item);
  const message = document.createElement("article");
  message.className = item.role === "user" ? "message user-message" : "message assistant-copy";
  const timestamp = renderMessageTime(item.created_ms, item.role);
  if (timestamp) message.append(timestamp);
  const content = document.createElement("div");
  content.className = "message-content";
  const source = item.text ?? "";
  try {
    if (!chatMarkdown) throw new Error("Chat formatter unavailable");
    const fragment = globalThis.DOMPurify.sanitize(chatMarkdown.parse(source), {
      USE_PROFILES: { html: true, mathMl: true },
      FORBID_TAGS: ["img", "audio", "video", "iframe", "form", "input", "style"],
      RETURN_DOM_FRAGMENT: true,
    });
    for (const link of fragment.querySelectorAll("a[href]")) {
      if (!/^https?:\/\//i.test(link.getAttribute("href"))) {
        link.replaceWith(...link.childNodes);
        continue;
      }
      link.target = "_blank";
      link.rel = "noopener noreferrer";
    }
    for (const table of fragment.querySelectorAll("table")) {
      const scroll = document.createElement("div");
      scroll.className = "message-table";
      table.replaceWith(scroll);
      scroll.append(table);
    }
    for (const pre of fragment.querySelectorAll("pre")) {
      const code = pre.querySelector("code");
      if (!code) continue;
      const block = document.createElement("section");
      block.className = "message-code";
      const toolbar = document.createElement("header");
      const language = document.createElement("span");
      language.textContent = [...code.classList].find(value => value.startsWith("language-"))?.slice(9) || "Code";
      const copy = document.createElement("button");
      copy.type = "button";
      copy.className = "button quiet";
      copy.textContent = "Copy";
      copy.setAttribute("aria-label", "Copy code");
      copy.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(code.textContent);
          copy.textContent = "Copied";
        } catch { copy.textContent = "Select text to copy"; }
        setTimeout(() => { copy.textContent = "Copy"; }, 1800);
      });
      const wrap = document.createElement("button");
      wrap.type = "button";
      wrap.className = "button quiet";
      wrap.textContent = "Wrap";
      wrap.setAttribute("aria-pressed", "false");
      wrap.addEventListener("click", () => {
        const enabled = block.classList.toggle("wrap-code");
        wrap.setAttribute("aria-pressed", String(enabled));
      });
      toolbar.append(language, wrap, copy);
      pre.replaceWith(block);
      block.append(toolbar, pre);
    }
    for (const table of fragment.querySelectorAll(".message-table")) {
      table.tabIndex = 0;
      table.setAttribute("role", "region");
      table.setAttribute("aria-label", "Scrollable table");
    }
    content.append(fragment);
  } catch {
    content.classList.add("raw-message-content");
    content.textContent = source;
  }
  const raw = document.createElement("details");
  raw.className = "raw-message";
  const summary = document.createElement("summary");
  summary.textContent = "Raw text";
  const original = document.createElement("pre");
  original.textContent = source;
  raw.append(summary, original);
  message.append(content, raw);
  if (item.attachments?.length) {
    message.append(renderAttachmentCards(item.attachments, item.chat_id ?? currentChat()?.hostId));
  }
  if (item.captures?.length) {
    message.append(renderCaptureGroup({...item, chat_id:item.chat_id ?? currentChat()?.hostId}));
  }
  return message;
}
