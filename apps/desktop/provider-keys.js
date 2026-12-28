"use strict";

(() => {
  const form = document.getElementById("provider-key-form");
  const list = document.getElementById("provider-key-list");
  const status = document.getElementById("provider-key-status");
  const results = document.getElementById("provider-key-results");
  const tab = document.getElementById("settings-api-keys-tab");
  if (window.DeviceSession?.active) {
    tab.hidden = true;
    return;
  }

  function render({ keys }) {
    list.replaceChildren();
    for (const key of keys) {
      const row = document.createElement("article");
      row.className = "devices-peer";
      const name = document.createElement("strong");
      name.textContent = key.name;
      const check = document.createElement("button");
      check.type = "button";
      check.className = "button quiet";
      check.textContent = "Check 3 models concurrently";
      check.addEventListener("click", async () => {
        check.disabled = true;
        results.replaceChildren();
        status.textContent = "Checking models with short OpenRouter requests…";
        try {
          const response = await callConnector("/api/provider-keys", {
            action: "check", id: key.id, concurrent: true,
          });
          for (const result of response.results) {
            const item = document.createElement("li");
            const state = result.passed ? "Passed" : `Failed${result.http_status ? ` (HTTP ${result.http_status})` : ""}`;
            item.textContent = `${result.model} · ${state} · ${result.latency_ms ?? 0} ms`;
            results.append(item);
          }
          status.textContent = "Connection check complete.";
        } catch (error) {
          status.textContent = error.message;
        } finally {
          check.disabled = false;
        }
      });
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "button quiet";
      remove.textContent = "Remove";
      remove.setAttribute("aria-label", `Remove ${key.name}`);
      remove.addEventListener("click", async () => {
        remove.disabled = true;
        try {
          render(await callConnector("/api/provider-keys", { action: "remove", id: key.id }));
          status.textContent = "Key removed from this device.";
        } catch (error) {
          status.textContent = error.message;
          remove.disabled = false;
        }
      });
      row.append(name, check, remove);
      list.append(row);
    }
    if (!keys.length) list.textContent = "No API keys saved.";
  }

  form.addEventListener("submit", async event => {
    event.preventDefault();
    const submit = form.querySelector("button");
    const input = form.elements.namedItem("key");
    submit.disabled = true;
    try {
      render(await callConnector("/api/provider-keys", {
        action: "add",
        name: form.elements.namedItem("label").value,
        key: input.value.trim(),
      }));
      form.reset();
      status.textContent = "OpenRouter key saved.";
    } catch (error) {
      status.textContent = error.message;
    } finally {
      input.value = "";
      submit.disabled = false;
    }
  });

  document.addEventListener("desktop-tab-changed", async event => {
    if (event.detail !== tab.id) return;
    try {
      render(await callConnector("/api/provider-keys"));
    } catch (error) {
      status.textContent = error.message;
    }
  });
})();
