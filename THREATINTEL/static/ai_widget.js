
(function () {
  "use strict";

  // Where the AI routes live. Leave empty when the page is served by your Flask app.
  var BASE = window.AI_BASE || "";

  // Get the scan data. Order of preference:
  //  1) window.AI_SCAN (optional, set by your page)
  //  2) <script type="application/json" id="ai-scan-data"> (optional)
  //  3) the visible text of the page (automatic, works with no setup)
  function getScanData() {
    if (window.AI_SCAN && typeof window.AI_SCAN === "object") {
      return { scan: window.AI_SCAN, page_text: "" };
    }
    var el = document.getElementById("ai-scan-data");
    if (el) {
      try { return { scan: JSON.parse(el.textContent), page_text: "" }; } catch (e) {}
    }
    var target = document.querySelector("[data-ai-target]") ||
                 document.querySelector("main") || document.body;
    var clone = target.cloneNode(true);
    var nodes = clone.querySelectorAll("#ai-panel, script, style, nav");
    for (var i = 0; i < nodes.length; i++) nodes[i].remove();
    var text = (clone.textContent || "").replace(/\s+/g, " ").trim().slice(0, 3000);
    return { scan: {}, page_text: text };
  }

  function showBadge(source) {
    var badge = document.getElementById("ai-badge");
    badge.textContent = source === "ai" ? "AI-generated" : "Rule-based";
    badge.classList.remove("d-none");
  }

  function post(path, payload) {
    if (location.protocol === "file:") {
      return Promise.reject(new Error(
        "Open this page through your Flask server (http://127.0.0.1:5000), not as a file."));
    }
    return fetch(BASE + path, {
      method: "POST",
      credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRFToken": ((document.querySelector('meta[name="csrf-token"]') || {}).content || "") },
      body: JSON.stringify(payload)
    }).then(function (res) {
      if (res.status === 404) {
        throw new Error("AI route not found. Register ai_bp in app.py and restart.");
      }
      if (!res.ok) { throw new Error("Server error " + res.status); }
      return res.json();
    });
  }

  function run(path, extra, outId) {
    var out = document.getElementById(outId);
    out.textContent = "Working...";
    var d = getScanData();
    var payload = { scan: d.scan, page_text: d.page_text };
    for (var k in extra) payload[k] = extra[k];
    post(path, payload).then(function (data) {
      out.textContent = data.text;   // textContent, not innerHTML: safe from XSS
      showBadge(data.source);
    }).catch(function (err) {
      out.textContent = "Error: " + err.message;
    });
  }

  document.getElementById("ai-summary-btn").addEventListener("click", function () {
    run("/ai/summary", {}, "ai-summary");
  });

  function ask() {
    var q = document.getElementById("ai-q").value.trim();
    if (!q) return;
    run("/ai/chat", { question: q }, "ai-answer");
  }
  document.getElementById("ai-ask").addEventListener("click", ask);
  document.getElementById("ai-q").addEventListener("keydown", function (e) {
    if (e.key === "Enter") { e.preventDefault(); ask(); }
  });
})();

