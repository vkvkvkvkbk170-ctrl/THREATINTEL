(function () {
  const token = document.querySelector('meta[name="csrf-token"]').content;
  const $ = (id) => document.getElementById(id);
  let timer = null;
  function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
  async function call(url, body) {
    const opt = body ? { method: "POST", headers: { "Content-Type": "application/json", "X-CSRFToken": token, "X-CSRF-Token": token }, body: JSON.stringify(body) } : {};
    const r = await fetch(url, opt);
    let d = {}; try { d = await r.json(); } catch (e) {}
    if (!r.ok) throw new Error(d.error || ("Request failed (" + r.status + ")"));
    return d;
  }
  function size(n) { return n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB"; }
  function busy(on) { $("ds-malware").disabled = on; $("ds-vuln").disabled = on; $("ds-full").disabled = on; }

  async function start(kind) {
    $("ds-results").hidden = true; $("ds-results").replaceChildren();
    $("ds-status").hidden = false; $("ds-progress").textContent = "Starting..."; $("ds-fill").style.width = "0";
    busy(true);
    try {
      const d = await call("/api/device/start", { kind: kind, preset: $("ds-preset").value, path: $("ds-path").value });
      timer = setInterval(() => poll(d.job), 1500);
    } catch (e) { busy(false); $("ds-progress").textContent = e.message; }
  }
  async function poll(id) {
    try {
      const j = await call("/api/device/job/" + id);
      $("ds-progress").textContent = j.progress + (j.total ? "  (" + j.done + "/" + j.total + ")" : "");
      $("ds-fill").style.width = j.total ? Math.round(100 * j.done / j.total) + "%" : "5%";
      if (j.state === "running") return;
      clearInterval(timer); busy(false);
      if (j.state === "error") { $("ds-progress").textContent = "Scan failed: " + j.error; return; }
      $("ds-status").hidden = true;
      render(j);
    } catch (e) { clearInterval(timer); busy(false); $("ds-progress").textContent = e.message; }
  }
  function render(j) {
    const box = $("ds-results"); box.hidden = false;
    box.append(el("h2", "", j.kind === "vuln" ? "Security check result" : j.kind === "full" ? "Whole device result" : "Malware scan result"), el("p", "", j.summary));
    if (j.kind !== "vuln") {
      if (j.cached) box.append(el("p", "muted small", j.cached + " unchanged file(s) were clean in a scan within the last 24 hours and were not rescanned."));
      if (j.skipped_types) box.append(el("p", "muted small", j.skipped_types + " image, audio, video and font file(s) were skipped for speed."));
      if (j.skipped) box.append(el("p", "muted small", j.skipped + " file(s) were skipped (too large or unreadable)."));
      if (j.truncated) box.append(el("p", "muted small", "Only the first 500 files were scanned. Choose a smaller folder for the rest."));
      if (j.errors) box.append(el("p", "muted small", "ClamAV could not check " + j.errors + " file(s)."));
      let last = "";
      j.findings.forEach((f) => {
        if (f.category !== last) { box.append(el("h3", "", f.category)); last = f.category; }
        const row = el("div", "ds-row");
        row.append(el("div", "", f.signature + "  [" + f.engines.join(", ") + "]"), el("div", "mono small", f.path),
                   el("div", "muted small", size(f.size) + (f.sha256 ? "  SHA-256: " + f.sha256 : "")));
        const b = el("button", "button", "Move to quarantine");
        b.type = "button";
        b.onclick = async () => {
          b.disabled = true;
          try { const r = await call("/api/device/quarantine", { job: j.id, id: f.id }); b.replaceWith(el("span", "muted small", "Moved to " + r.moved_to)); }
          catch (e) { b.disabled = false; b.after(el("span", "muted small", " " + e.message)); }
        };
        row.append(b); box.append(row);
      });
      if (j.findings.length) box.append(el("p", "muted small", "Paste a SHA-256 into the Hash Scanner to see what VirusTotal and MetaDefender say. A detection can be a false alarm, so check before deleting anything."));
    }
    const checks = j.kind === "vuln" ? j.findings : j.kind === "full" ? j.checks : [];
    if (j.kind === "full") box.append(el("h3", "", "Security checks"));
    checks.forEach((f) => {
      const row = el("div", "ds-row");
      const head = el("div", ""); head.append(el("span", "ds-badge ds-" + f.severity, f.severity), el("strong", "", f.title));
      row.append(head, el("div", "", f.detail));
      if (f.fix) row.append(el("div", "muted small", "Fix: " + f.fix));
      box.append(row);
    });
  }
  $("ds-malware").onclick = () => start("malware");
  $("ds-vuln").onclick = () => start("vuln");
  $("ds-full").onclick = () => start("full");
})();
