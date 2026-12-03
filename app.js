import { parseCsv, serializeCsv } from "./csv.js";

(() => {
  const SESSION_KEY_STORAGE = "rfg_wb_session_k_v2";
  const LEGACY_SESSION_KEY = "rfg_wb_session_k_v1";
  const LEGACY_CRM_STORAGE = "rfg_wb_crm_v1";

  const lockScreen = document.getElementById("lockScreen");
  const appRoot = document.getElementById("appRoot");
  const lockForm = document.getElementById("lockForm");
  const pwInput = document.getElementById("pwInput");
  const pwToggle = document.getElementById("pwToggle");
  const rememberCheck = document.getElementById("rememberCheck");
  const unlockBtn = document.getElementById("unlockBtn");
  const lockError = document.getElementById("lockError");
  const lockOutBtn = document.getElementById("lockOutBtn");
  const statsContainer = document.getElementById("mastheadStats");
  const scenarioGrid = document.getElementById("scenarioGrid");
  const filterPills = document.getElementById("filterPills");
  const searchInput = document.getElementById("searchInput");
  const sectionsHost = document.getElementById("sectionsHost");
  const emptyState = document.getElementById("emptyState");
  const localNotesEl = document.getElementById("localOnlyNotes");
  const modalBackdrop = document.getElementById("modalBackdrop");
  const modalTitle = document.getElementById("modalTitle");
  const modalSub = document.getElementById("modalSub");
  const modalHeadActions = document.getElementById("modalHeadActions");
  const modalBody = document.getElementById("modalBody");
  const modalCloseBtn = document.getElementById("modalCloseBtn");

  let masterAesKey = null;
  const kdfConfig = JSON.parse(document.getElementById("vaultConfig").textContent);
  const draftStorageKey = "rfg_wb_draft_" + kdfConfig.salt;
  const utf8 = new TextEncoder();
  sessionStorage.removeItem(LEGACY_SESSION_KEY);
  let sessionRequest = new AbortController();
  let modalRequest = new AbortController();
  let writeDraft = Promise.resolve();
  let manifestData = null;
  let currentFilter = "all";
  const CACHE_LIMIT = 48 * 1024 * 1024;
  const bytesCache = new Map();
  let cachedBytes = 0;
  const previewUrls = new Set();
  const downloadUrls = new Map();
  const previewTabs = new Map();
  let tabSweep = null;

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function escapeHtml(str) {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  async function deriveAesKeyFromPassword(password) {
    const cfg = kdfConfig;
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey(
      "raw",
      enc.encode(password),
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: b64ToBytes(cfg.salt),
        iterations: cfg.iterations,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"],
    );
  }

  function checkRequest(signal) {
    if (signal.aborted) throw new DOMException("会话或预览已关闭。", "AbortError");
  }

  function cacheAsset(path, bytes) {
    if (bytes.byteLength > CACHE_LIMIT) return;
    cachedBytes -= bytesCache.get(path)?.byteLength ?? 0;
    bytesCache.delete(path);
    while (cachedBytes + bytes.byteLength > CACHE_LIMIT) {
      const oldest = bytesCache.keys().next().value;
      cachedBytes -= bytesCache.get(oldest).byteLength;
      bytesCache.delete(oldest);
    }
    bytesCache.set(path, bytes);
    cachedBytes += bytes.byteLength;
  }

  async function decryptVaultBytes(relVaultPath, { key = masterAesKey, signal = modalRequest.signal, cache = true } = {}) {
    if (!/^vault\/[fm]_[a-f0-9]{32}\.enc$/.test(relVaultPath) || !key) throw new Error("资产请求无效。");
    checkRequest(signal);
    const retained = cache && bytesCache.get(relVaultPath);
    if (retained) {
      bytesCache.delete(relVaultPath);
      bytesCache.set(relVaultPath, retained);
      return retained;
    }
    const res = await fetch(`./${relVaultPath}`, { cache: "no-store", signal });
    if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${relVaultPath}`);
    const raw = new Uint8Array(await res.arrayBuffer());
    checkRequest(signal);
    const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.subarray(0, 12) }, key, raw.subarray(12));
    checkRequest(signal);
    const bytes = new Uint8Array(plainBuf);
    if (cache) cacheAsset(relVaultPath, bytes);
    return bytes;
  }

  async function digest(bytes) {
    return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
      (value) => value.toString(16).padStart(2, "0")).join("");
  }

  function draftAad(base) {
    return utf8.encode("rfg-workbench-crm-draft:" + base);
  }

  async function saveDraft(base, rows, key) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: draftAad(base) },
      key, utf8.encode(JSON.stringify(rows)));
    localStorage.setItem(draftStorageKey, JSON.stringify({
      base, iv: Array.from(iv), cipher: Array.from(new Uint8Array(cipher)),
    }));
  }

  async function readDraft(key) {
    const raw = localStorage.getItem(draftStorageKey);
    if (!raw) return null;
    const { base, iv, cipher } = JSON.parse(raw);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: Uint8Array.from(iv), additionalData: draftAad(base) },
      key, Uint8Array.from(cipher));
    return { base, rows: JSON.parse(new TextDecoder().decode(plain)) };
  }

  function exportCrm(rows, base) {
    const name = base === "legacy" ? "rfg_outreach_tracker_updated.csv" : `rfg_outreach_tracker_updated_${base}.csv`;
    triggerDownload(utf8.encode(serializeCsv(rows)), name, "text/csv;charset=utf-8");
  }

  async function decryptVaultText(relVaultPath, options) {
    const bytes = await decryptVaultBytes(relVaultPath, options);
    return new TextDecoder().decode(bytes);
  }

  function previewUrl(blob) {
    const url = URL.createObjectURL(blob);
    previewUrls.add(url);
    return url;
  }

  function clearModalResources() {
    modalRequest.abort();
    for (const url of previewUrls) URL.revokeObjectURL(url);
    previewUrls.clear();
  }

  function releasePreviewTabs(close = false) {
    for (const [tab, urls] of previewTabs) {
      if (close) tab.close();
      if (close || tab.closed) {
        urls.forEach((url) => URL.revokeObjectURL(url));
        previewTabs.delete(tab);
      }
    }
    if (!previewTabs.size && tabSweep !== null) {
      clearInterval(tabSweep);
      tabSweep = null;
    }
  }

  function openPreviewTab(blob, wrapper) {
    const tab = window.open("about:blank", "_blank");
    if (!tab) {
      modalSub.textContent = "浏览器阻止打开标签页。";
      return;
    }
    tab.opener = null;
    const urls = [URL.createObjectURL(blob)];
    if (wrapper) urls.push(URL.createObjectURL(wrapper(urls[0])));
    previewTabs.set(tab, urls);
    if (tabSweep === null) tabSweep = setInterval(releasePreviewTabs, 2000);
    tab.location.replace(urls.at(-1));
  }

  function triggerDownload(bytes, filename, mimeType) {
    const blob = bytes instanceof Blob ? bytes : new Blob([bytes], { type: mimeType || "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    downloadUrls.set(url, setTimeout(() => {
      URL.revokeObjectURL(url);
      downloadUrls.delete(url);
    }, 60_000));
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  async function copyToClipboard(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    if (btn) {
      const old = btn.textContent;
      btn.textContent = "已复制";
      setTimeout(() => {
        btn.textContent = old;
      }, 1500);
    }
  }

  function renderInlineMd(rawText) {
    let html = escapeHtml(rawText);
    html = html.replace(/`([^`]+)`/g, "<code>$1</code>");
    html = html.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    html = html.replace(/\[([^\]]+)\]\((https?:\/\/[^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener" style="color:var(--blue);text-decoration:underline;">$1</a>');
    return html;
  }

  function renderMarkdown(md) {
    const lines = md.replace(/\r\n/g, "\n").split("\n");
    const out = [];
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      if (line.startsWith("```")) {
        const codeLines = [];
        i++;
        while (i < lines.length && !lines[i].startsWith("```")) {
          codeLines.push(lines[i]);
          i++;
        }
        i++;
        out.push(`<pre><code>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
        continue;
      }
      if (line.startsWith("### ")) {
        out.push(`<h3>${renderInlineMd(line.slice(4))}</h3>`);
        i++;
        continue;
      }
      if (line.startsWith("## ")) {
        out.push(`<h2>${renderInlineMd(line.slice(3))}</h2>`);
        i++;
        continue;
      }
      if (line.startsWith("# ")) {
        out.push(`<h1>${renderInlineMd(line.slice(2))}</h1>`);
        i++;
        continue;
      }
      if (line.trim() === "---") {
        out.push('<hr style="border:0;border-top:1px solid var(--line);margin:16px 0;" />');
        i++;
        continue;
      }
      if (line.startsWith(">")) {
        const qLines = [];
        while (i < lines.length && lines[i].startsWith(">")) {
          qLines.push(renderInlineMd(lines[i].replace(/^>\s?/, "")));
          i++;
        }
        out.push(`<blockquote>${qLines.join("<br />")}</blockquote>`);
        continue;
      }
      if (line.includes("|") && i + 1 < lines.length && /^\s*\|?[\s:|-]+\|/.test(lines[i + 1])) {
        const parseRow = (r) => r.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => renderInlineMd(c.trim()));
        const headers = parseRow(lines[i]);
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].includes("|") && lines[i].trim() !== "") {
          rows.push(parseRow(lines[i]));
          i++;
        }
        out.push(
          `<table><thead><tr>${headers.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows
            .map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`)
            .join("")}</tbody></table>`,
        );
        continue;
      }
      if (/^\s*[-*]\s+/.test(line)) {
        const items = [];
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
          items.push(`<li>${renderInlineMd(lines[i].replace(/^\s*[-*]\s+/, ""))}</li>`);
          i++;
        }
        out.push(`<ul>${items.join("")}</ul>`);
        continue;
      }
      if (/^\s*\d+\.\s+/.test(line)) {
        const items = [];
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          items.push(`<li>${renderInlineMd(lines[i].replace(/^\s*\d+\.\s+/, ""))}</li>`);
          i++;
        }
        out.push(`<ol>${items.join("")}</ol>`);
        continue;
      }
      if (line.trim() === "") {
        i++;
        continue;
      }
      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() !== "" &&
        !lines[i].startsWith("#") &&
        !lines[i].startsWith(">") &&
        !lines[i].startsWith("```") &&
        !/^\s*[-*]\s+/.test(lines[i]) &&
        !/^\s*\d+\.\s+/.test(lines[i])
      ) {
        pLines.push(renderInlineMd(lines[i]));
        i++;
      }
      out.push(`<p>${pLines.join("<br />")}</p>`);
    }
    return out.join("\n");
  }

  function openModal(title, sub, buttonsHtml, wide = false) {
    clearModalResources();
    modalRequest = new AbortController();
    modalTitle.textContent = title;
    modalSub.textContent = sub || "";
    modalHeadActions.innerHTML = buttonsHtml || "";
    modalBody.innerHTML = '<p style="font-family:var(--font-ui);font-size:13px;color:var(--muted);">正在浏览器本地解密...</p>';
    const shell = modalBackdrop.querySelector(".modal-shell");
    if (shell) shell.classList.toggle("modal-shell--wide", Boolean(wide));
    modalBackdrop.classList.remove("hidden");
    return modalRequest.signal;
  }

  function closeModal() {
    clearModalResources();
    modalBackdrop.classList.add("hidden");
    const shell = modalBackdrop.querySelector(".modal-shell");
    if (shell) shell.classList.remove("modal-shell--wide");
    modalBody.innerHTML = "";
    modalHeadActions.innerHTML = "";
    modalTitle.textContent = "";
    modalSub.textContent = "";
  }

  modalCloseBtn.addEventListener("click", closeModal);
  modalBackdrop.addEventListener("click", (e) => {
    if (e.target === modalBackdrop) closeModal();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !modalBackdrop.classList.contains("hidden")) closeModal();
  });

  async function handleAction(item, statusEl, actionKind) {
    const setStatus = (msg) => {
      if (statusEl) statusEl.textContent = msg || "";
    };

    setStatus("");

    if (actionKind === "previewPdf") {
      openModal(item.title, `${item.filename} · ${item.size}`, "", true);
      try {
        const bytes = await decryptVaultBytes(item.vaultFile);
        const blob = new Blob([bytes], { type: "application/pdf" });
        const url = previewUrl(blob);
        modalHeadActions.innerHTML =
          '<button class="act-btn act-btn--primary" id="pdfTabBtn" type="button">新标签页打开</button>' +
          '<button class="act-btn" id="pdfModalDlBtn" type="button">下载 PDF</button>';
        document.getElementById("pdfTabBtn").onclick = () => openPreviewTab(blob);
        document.getElementById("pdfModalDlBtn").onclick = () =>
          triggerDownload(blob, item.filename);
        modalBody.innerHTML = `<iframe class="preview-frame" src="${url}" title="${escapeHtml(item.title)}"></iframe>`;
        setStatus("");
      } catch (err) {
        if (err.name === "AbortError") return;
        setStatus("解密失败");
        modalBody.innerHTML = `<p style="color:#8b1e0a;">PDF 解密失败：${escapeHtml(err.message)}</p>`;
      }
      return;
    }

    if (actionKind === "download") {
      try {
        setStatus("解密下载中...");
        const bytes = await decryptVaultBytes(item.vaultFile, { signal: sessionRequest.signal });
        triggerDownload(bytes, item.filename, item.mimeType);
        setStatus("");
      } catch (err) {
        if (err.name === "AbortError") return;
        setStatus("失败");
        alert("下载解密失败：" + err.message);
      }
      return;
    }

    if (actionKind === "openHtml") {
      openModal(item.title, `${item.filename} · 编辑算价或在新标签页打印 A4 PDF`, "", true);
      try {
        const htmlText = await decryptVaultText(item.vaultFile);
        const quotePolicy = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; form-action 'none'; base-uri 'none'">`;
        const protectedHtml = htmlText.replace(/^(\s*<!doctype html>)/i, "$1" + quotePolicy);
        const blob = new Blob([protectedHtml === htmlText ? quotePolicy + htmlText : protectedHtml], { type: "text/html;charset=utf-8" });
        const frame = (url) => `<iframe sandbox="allow-scripts allow-modals" class="preview-frame" src="${url}" title="${escapeHtml(item.title)}"></iframe>`;
        modalHeadActions.innerHTML =
          '<button class="act-btn act-btn--primary" id="quoteTabBtn" type="button">新标签页打开</button>' +
          '<button class="act-btn" id="htmlModalDlBtn" type="button">下载 HTML</button>';
        document.getElementById("quoteTabBtn").onclick = () => openPreviewTab(blob, (url) => new Blob([
          '<!doctype html><meta charset="utf-8"><link rel="icon" href="data:,"><style>body{margin:0}iframe{display:block;width:100vw;height:100vh;border:0}</style>',
          frame(url),
        ], { type: "text/html;charset=utf-8" }));
        document.getElementById("htmlModalDlBtn").onclick = () =>
          triggerDownload(utf8.encode(htmlText), item.filename, item.mimeType);
        modalBody.innerHTML = frame(previewUrl(blob));
        setStatus("");
      } catch (err) {
        if (err.name === "AbortError") return;
        setStatus("失败");
        modalBody.innerHTML = `<p style="color:#8b1e0a;">模板解密失败：${escapeHtml(err.message)}</p>`;
      }
      return;
    }

    if (actionKind === "readMd") {
      openModal(item.title, `${item.filename} · ${item.size}`, "");
      try {
        const text = await decryptVaultText(item.vaultFile);
        modalHeadActions.innerHTML =
          '<button class="act-btn act-btn--primary" id="mdCopyBtn" type="button">一键复制全文</button>' +
          '<button class="act-btn" id="mdDlBtn" type="button">下载原文件</button>';
        document.getElementById("mdCopyBtn").onclick = (e) => copyToClipboard(text, e.target);
        document.getElementById("mdDlBtn").onclick = () =>
          triggerDownload(new TextEncoder().encode(text), item.filename, item.mimeType);
        modalBody.innerHTML = `<article class="md-article">${
          item.filename.endsWith(".md") ? renderMarkdown(text) : `<pre>${escapeHtml(text)}</pre>`
        }</article>`;
      } catch (err) {
        if (err.name === "AbortError") return;
        modalBody.innerHTML = `<p style="color:#8b1e0a;">解密失败：${escapeHtml(err.message)}</p>`;
      }
      return;
    }

    if (actionKind === "openVideo") {
      openModal(item.title, `${item.filename} · ${item.size}`, "");
      try {
        const bytes = await decryptVaultBytes(item.vaultFile);
        const blob = new Blob([bytes], { type: "video/mp4" });
        const url = previewUrl(blob);
        modalHeadActions.innerHTML = '<button class="act-btn act-btn--primary" id="vidDlBtn" type="button">下载 MP4</button>';
        document.getElementById("vidDlBtn").onclick = () => triggerDownload(blob, item.filename);
        modalBody.innerHTML = `<video class="video-box" controls playsinline preload="metadata" src="${url}"></video>`;
      } catch (err) {
        if (err.name === "AbortError") return;
        modalBody.innerHTML = `<p style="color:#8b1e0a;">视频解密失败：${escapeHtml(err.message)}</p>`;
      }
      return;
    }

    if (actionKind === "openCrm") {
      const signal = openModal("BD 外联客户追踪表", "草稿加密保存在当前设备，可导出 CSV。", "");
      try {
        const key = masterAesKey;
        const baselineBytes = await decryptVaultBytes(item.vaultFile);
        const baselineRows = parseCsv(new TextDecoder().decode(baselineBytes));
        const base = await digest(baselineBytes);
        await writeDraft;
        let draft = await readDraft(key);
        const legacy = localStorage.getItem(LEGACY_CRM_STORAGE);
        if (legacy && !draft) {
          const rows = JSON.parse(legacy);
          if (Array.isArray(rows) && rows.length > 1 && rows.every((row) => Array.isArray(row) && row.every((cell) => typeof cell === "string"))) {
            draft = { base: "legacy", rows };
            await saveDraft(draft.base, draft.rows, key);
            localStorage.removeItem(LEGACY_CRM_STORAGE);
          }
        }
        if (signal.aborted) return;
        let workingRows = (draft?.base === base ? draft.rows : baselineRows).map((row) => [...row]);
        const conflict = draft && draft.base !== base ? draft : null;
        const saveLocal = () => {
          const rows = workingRows.map((row) => [...row]);
          if (conflict) return;
          writeDraft = writeDraft.then(() => saveDraft(base, rows, key)).catch(() => {
            if (!signal.aborted) modalSub.textContent = "草稿保存失败。请先导出 CSV。";
          });
        };
        modalHeadActions.innerHTML =
          '<button class="act-btn act-btn--primary" id="crmAddBtn" type="button">+ 新增一行</button>' +
          '<button class="act-btn" id="crmExportBtn" type="button">导出 CSV</button>' +
          '<button class="act-btn" id="crmResetBtn" type="button">重置云端基线</button>' +
          (conflict ? '<button class="act-btn" id="crmRecoverBtn" type="button">导出旧草稿</button>' : '');
        if (conflict) {
          modalSub.textContent = "旧草稿使用不同的基线。可导出旧草稿，核对后重新导入。";
          document.getElementById("crmRecoverBtn").onclick = () => exportCrm(conflict.rows, conflict.base);
          document.getElementById("crmAddBtn").disabled = true;
        }

        const headers = [...(workingRows[0] || [])];
        const width = Math.max(...workingRows.map((row) => row.length));
        for (let col = headers.length; col < width; col++) headers.push(`原表附加字段 ${col - workingRows[0].length + 1}`);
        let crmSearch = "";
        let crmPriority = "all";
        const prioIdx = 0;

        const renderToolbar = () => {
          const prios = ["all", ...new Set(workingRows.slice(1).map((r) => r[prioIdx]).filter(Boolean))];
          modalBody.innerHTML = `
            <div class="crm-toolbar">
              <input id="crmFilterInput" type="search" value="${escapeHtml(crmSearch)}" placeholder="搜索品牌、机构、联系人、备注..." style="width:260px;" />
              <select id="crmPrioSelect">${prios
                .map((p) => `<option value="${escapeHtml(p)}"${p === crmPriority ? " selected" : ""}>${p === "all" ? "全部优先级" : escapeHtml(p)}</option>`)
                .join("")}</select>
              <span id="crmCount" style="font-size:12px;color:var(--muted);"></span>
            </div>
            <div class="crm-table-wrap">
              <table class="crm-table">
                <thead><tr>${headers.map((h) => `<th>${escapeHtml(h)}</th>`).join("")}</tr></thead>
                <tbody id="crmTableBody"></tbody>
              </table>
            </div>`;
          document.getElementById("crmFilterInput").oninput = (e) => {
            crmSearch = e.target.value;
            renderRows();
          };
          document.getElementById("crmPrioSelect").onchange = (e) => {
            crmPriority = e.target.value;
            renderRows();
          };
        };

        const renderRows = () => {
          const tbody = document.getElementById("crmTableBody");
          const countEl = document.getElementById("crmCount");
          if (!tbody || !countEl) return;
          let shown = 0;
          tbody.innerHTML = workingRows
            .slice(1)
            .map((row, idx) => {
              const realIdx = idx + 1;
              const matchPrio = crmPriority === "all" || row[prioIdx] === crmPriority;
              const matchText = !crmSearch || row.join(" ").toLowerCase().includes(crmSearch.toLowerCase());
              if (!matchPrio || !matchText) return "";
              shown += 1;
              return `<tr>${headers
                .map(
                  (_, cIdx) => {
                    const value = escapeHtml(row[cIdx] || "");
                    const attrs = `class="crm-cell-input" data-r="${realIdx}" data-c="${cIdx}" ${conflict || cIdx >= row.length ? "disabled" : ""}`;
                    const field = cIdx === workingRows[0].length - 1 || /[\r\n]/.test(row[cIdx] || "")
                      ? `<textarea ${attrs} rows="2">${value}</textarea>`
                      : `<input ${attrs} value="${value}" />`;
                    return `<td>${field}</td>`;
                  },
                )
                .join("")}</tr>`;
            })
            .join("");
          countEl.textContent = `显示 ${shown} / 共 ${workingRows.length - 1} 条记录`;
          for (const inp of tbody.querySelectorAll(".crm-cell-input")) {
            inp.onchange = (e) => {
              const r = Number(e.target.dataset.r);
              const c = Number(e.target.dataset.c);
              workingRows[r][c] = e.target.value;
              saveLocal();
            };
          }
        };

        document.getElementById("crmAddBtn").onclick = () => {
          const newRow = new Array(workingRows[0].length).fill("");
          newRow[0] = "P1-核心渠道";
          newRow[6] = "待首次触达";
          workingRows.splice(1, 0, newRow);
          saveLocal();
          renderRows();
        };
        document.getElementById("crmExportBtn").onclick = () => exportCrm(workingRows, base);
        document.getElementById("crmResetBtn").onclick = async () => {
          if (!confirm("确定丢弃浏览器草稿并恢复云端基线？")) return;
          await writeDraft;
          localStorage.removeItem(draftStorageKey);
          if (!signal.aborted) await handleAction(item, statusEl, actionKind);
        };
        renderToolbar();
        renderRows();
      } catch (err) {
        if (err.name === "AbortError") return;
        modalBody.innerHTML = `<p style="color:#8b1e0a;">CRM 表加载失败：${escapeHtml(err.message)}</p>`;
      }
      return;
    }

    if (actionKind === "openGallery") {
      const { files } = manifestData.galleries[item.galleryId];
      const signal = openModal(item.title, `${files.length} 个素材 · 点击图片可放大或单独下载`, "");
      const pictures = files.filter((file) => file.mimeType.startsWith("image/"));
      const texts = files.filter((file) => !file.mimeType.startsWith("image/"));
      modalBody.innerHTML = '<div class="gallery-texts"></div><div class="gallery-grid"></div>';
      const textHost = modalBody.querySelector(".gallery-texts");
      const grid = modalBody.querySelector(".gallery-grid");
      const loading = document.createElement("p");
      loading.className = "gallery-status";
      loading.setAttribute("role", "status");
      loading.textContent = "正在打开图组…";
      grid.before(loading);
      const load = async (file, host, render) => {
        if (signal.aborted) return;
        try {
          const bytes = await decryptVaultBytes(file.vaultFile, { signal });
          checkRequest(signal);
          render(bytes);
        } catch (error) {
          if (signal.aborted) return;
          const note = document.createElement("p");
          note.className = "gallery-error";
          note.textContent = `${file.filename} 加载失败`;
          host.append(note);
        }
      };
      // Start supplemental text independently so a slow document does not hold up photos.
      for (const file of texts) {
        const slot = document.createElement("div");
        textHost.append(slot);
        void load(file, slot, (bytes) => {
          const text = new TextDecoder().decode(bytes);
          const block = document.createElement("section");
          block.className = "gallery-text";
          block.innerHTML = `<div><strong>${escapeHtml(file.filename)}</strong>
            <button class="act-btn act-btn--primary" type="button">复制文本</button></div><pre>${escapeHtml(text)}</pre>`;
          const button = block.querySelector("button");
          button.onclick = () => copyToClipboard(text, button);
          slot.append(block);
        });
      }
      for (const [index, file] of pictures.entries()) {
        await load(file, grid, (bytes) => {
          const blob = new Blob([bytes], { type: file.mimeType });
          const card = document.createElement("div");
          card.className = "gallery-card";
          card.innerHTML = `<button class="gallery-thumb" type="button" aria-label="放大 ${escapeHtml(file.filename)}">
            <img src="${previewUrl(blob)}" alt="${escapeHtml(file.filename)}" decoding="async" /></button>
            <div class="gallery-meta"><span>${escapeHtml(file.filename)}</span>
            <button class="act-btn" data-dl-idx="${index}" type="button">下载 (${escapeHtml(file.size)})</button></div>`;
          card.querySelector(".gallery-thumb").onclick = () => openPreviewTab(blob);
          card.querySelector("[data-dl-idx]").onclick = () => triggerDownload(blob, file.filename);
          grid.append(card);
        });
        loading.remove();
        if (signal.aborted) break;
      }
      loading.remove();
      return;
    }

    if (actionKind === "openCopyLib") {
      const lib = manifestData.socialCopyLibrary;
      const signal = openModal("2026-11 全平台文案与 14 天排期库", `共 ${lib.totalFiles} 份平台发帖文案，点击即在浏览器端解密并可一键复制`, "");
      modalBody.innerHTML = `
        <div class="copy-lib-layout">
          <div class="copy-sidebar">
            ${lib.groups
              .map(
                (g) => `
              <div class="copy-group-title">${escapeHtml(g.label)}</div>
              ${g.files
                .map(
                  (f) =>
                    `<button class="copy-file-btn" data-vault="${escapeHtml(f.vaultFile)}" data-name="${escapeHtml(
                      f.filename,
                    )}" data-is-md="${f.filename.endsWith(".md") ? "1" : "0"}" type="button">${escapeHtml(
                      f.label,
                    )}</button>`,
                )
                .join("")}`,
              )
              .join("")}
          </div>
          <div id="copyLibMain" style="overflow:auto;max-height:68vh;">
            <p style="font-family:var(--font-ui);font-size:13px;color:var(--muted);">从左侧任意平台选择一条文案即可查看并复制。</p>
          </div>
        </div>`;

      const mainEl = document.getElementById("copyLibMain");
      const btns = [...modalBody.querySelectorAll(".copy-file-btn")];
      let pendingDoc;
      signal.addEventListener("abort", () => pendingDoc?.abort(), { once: true });
      const loadDoc = async (btn) => {
        pendingDoc?.abort();
        pendingDoc = new AbortController();
        const request = pendingDoc.signal;
        modalHeadActions.replaceChildren();
        for (const b of btns) b.classList.toggle("is-active", b === btn);
        mainEl.innerHTML = '<p style="font-family:var(--font-ui);font-size:12.5px;color:var(--muted);">解密中...</p>';
        try {
          const text = await decryptVaultText(btn.dataset.vault, { signal: request });
          checkRequest(request);
          const isMd = btn.dataset.isMd === "1";
          modalHeadActions.innerHTML =
            '<button class="act-btn act-btn--primary" id="libCopyBtn" type="button">复制本篇文案</button>' +
            '<button class="act-btn" id="libDlBtn" type="button">下载文本</button>';
          document.getElementById("libCopyBtn").onclick = (e) => copyToClipboard(text, e.target);
          document.getElementById("libDlBtn").onclick = () =>
            triggerDownload(new TextEncoder().encode(text), btn.dataset.name, "text/plain;charset=utf-8");
          mainEl.innerHTML = isMd
            ? `<article class="md-article">${renderMarkdown(text)}</article>`
            : `<pre style="margin:0;white-space:pre-wrap;font-family:var(--font-ui);font-size:13px;line-height:1.65;background:#fff;padding:16px;border:1px solid var(--line);">${escapeHtml(
                text,
              )}</pre>`;
        } catch (err) {
          if (request.aborted) return;
          mainEl.innerHTML = `<p style="color:#8b1e0a;">解密失败：${escapeHtml(err.message)}</p>`;
        }
      };
      for (const b of btns) b.addEventListener("click", () => loadDoc(b));
      if (btns[0]) loadDoc(btns[0]);
    }
  }

  function buildActionButtons(item) {
    switch (item.kind) {
      case "pdf":
        return (
          '<button class="act-btn act-btn--primary" data-act="previewPdf" type="button">在线预览</button>' +
          '<button class="act-btn" data-act="download" type="button">下载 PDF</button>'
        );
      case "html":
        return (
          '<button class="act-btn act-btn--primary" data-act="openHtml" type="button">打开可编辑报价单</button>' +
          '<button class="act-btn" data-act="download" type="button">下载 HTML</button>'
        );
      case "markdown":
      case "text":
        return (
          '<button class="act-btn act-btn--primary" data-act="readMd" type="button">在线阅读 / 复制</button>' +
          '<button class="act-btn" data-act="download" type="button">下载原文件</button>'
        );
      case "crm":
        return (
          '<button class="act-btn act-btn--primary" data-act="openCrm" type="button">打开 CRM 追踪表</button>' +
          '<button class="act-btn" data-act="download" type="button">下载 CSV</button>'
        );
      case "video":
        return (
          '<button class="act-btn act-btn--primary" data-act="openVideo" type="button">在线播放</button>' +
          '<button class="act-btn" data-act="download" type="button">下载 MP4</button>'
        );
      case "gallery":
        return '<button class="act-btn act-btn--primary" data-act="openGallery" type="button">打开高清图组</button>';
      case "copyLib":
        return '<button class="act-btn act-btn--primary" data-act="openCopyLib" type="button">打开全平台文案库</button>';
      default:
        return '<button class="act-btn act-btn--primary" data-act="download" type="button">下载原文件</button>';
    }
  }

  function renderWorkbench(data) {
    manifestData = data;
    const itemById = new Map();
    for (const sec of data.sections) {
      for (const item of sec.items) itemById.set(item.id, item);
    }

    statsContainer.innerHTML = `
      <div class="m-stat"><strong>06</strong><span>云端核心板块</span></div>
      <div class="m-stat"><strong>${itemById.size}</strong><span>已加密可执行项</span></div>
      <div class="m-stat"><strong>${escapeHtml(data.vaultTotalSize)}</strong><span>云端密文库总体积</span></div>`;

    scenarioGrid.innerHTML = data.scenarios
      .map(
        (sc) => `
      <article class="scenario-card">
        <span class="scenario-num">SCENARIO ${escapeHtml(sc.num)}</span>
        <h3>${escapeHtml(sc.title)}</h3>
        <p>${escapeHtml(sc.desc)}</p>
        <button class="scenario-btn" data-item-id="${escapeHtml(sc.itemId)}" data-act="${escapeHtml(sc.action)}" type="button">
          <span>${escapeHtml(sc.cta)} →</span>
          <small>${escapeHtml(sc.size)}</small>
        </button>
      </article>`,
      )
      .join("");

    for (const btn of scenarioGrid.querySelectorAll(".scenario-btn")) {
      btn.addEventListener("click", () => {
        const targetItem = itemById.get(btn.dataset.itemId);
        if (targetItem) handleAction(targetItem, null, btn.dataset.act);
      });
    }

    filterPills.innerHTML =
      '<button class="pill is-active" data-filter="all" type="button">全部显示</button>' +
      data.sections
        .map((s) => `<button class="pill" data-filter="${escapeHtml(s.id)}" type="button">${escapeHtml(s.code)} ${escapeHtml(s.title)}</button>`)
        .join("");

    sectionsHost.innerHTML = data.sections
      .map(
        (sec) => `
      <section class="asset-section" id="${escapeHtml(sec.id)}" data-section="${escapeHtml(sec.id)}">
        <div class="sec-header">
          <div class="sec-title-wrap">
            <span class="sec-code">${escapeHtml(sec.code)}</span>
            <h2>${escapeHtml(sec.title)}</h2>
            <span class="sec-en">${escapeHtml(sec.subtitle)}</span>
          </div>
          <span class="sec-meta">加密包体积 ${escapeHtml(sec.cloudSize)}</span>
        </div>
        <p class="sec-summary">${escapeHtml(sec.summary)}</p>
        <div class="item-grid">
          ${sec.items
            .map(
              (item) => `
            <article class="item-card" data-item-id="${escapeHtml(item.id)}" data-search="${escapeHtml(
                `${sec.code} ${sec.title} ${item.title} ${item.desc} ${item.source} ${item.filename || ""}`,
              ).toLowerCase()}">
              <div class="item-top">
                <div class="tag-row">
                  <span class="src-tag ${item.source === "Antigravity" ? "src-tag--ag" : ""}">${escapeHtml(item.source)}</span>
                  ${item.badge ? `<span class="badge-star">${escapeHtml(item.badge)}</span>` : ""}
                </div>
                <span class="item-stats">${escapeHtml(item.size)} · ${escapeHtml(item.date)}</span>
              </div>
              <h3 class="item-title">${escapeHtml(item.title)}</h3>
              <p class="item-desc">${escapeHtml(item.desc)}</p>
              <div class="item-actions">
                ${buildActionButtons(item)}
                <span class="act-status"></span>
              </div>
            </article>`,
            )
            .join("")}
        </div>
      </section>`,
      )
      .join("");

    for (const card of sectionsHost.querySelectorAll(".item-card")) {
      const targetItem = itemById.get(card.dataset.itemId);
      const statusEl = card.querySelector(".act-status");
      for (const btn of card.querySelectorAll("[data-act]")) {
        btn.addEventListener("click", () => handleAction(targetItem, statusEl, btn.dataset.act));
      }
    }

    localNotesEl.textContent = data.localOnlyNote;

    const pills = [...filterPills.querySelectorAll(".pill")];
    const secEls = [...sectionsHost.querySelectorAll(".asset-section")];
    const applyFilter = () => {
      const q = (searchInput.value || "").trim().toLowerCase();
      let visibleCount = 0;
      for (const sec of secEls) {
        if (currentFilter !== "all" && sec.dataset.section !== currentFilter) {
          sec.style.display = "none";
          continue;
        }
        let hits = 0;
        for (const card of sec.querySelectorAll(".item-card")) {
          const match = !q || card.dataset.search.includes(q);
          card.style.display = match ? "flex" : "none";
          if (match) hits += 1;
        }
        sec.style.display = hits > 0 ? "block" : "none";
        visibleCount += hits;
      }
      emptyState.style.display = visibleCount === 0 ? "block" : "none";
    };

    for (const pill of pills) {
      pill.addEventListener("click", () => {
        currentFilter = pill.dataset.filter;
        for (const p of pills) p.classList.toggle("is-active", p === pill);
        applyFilter();
      });
    }
    searchInput.oninput = applyFilter;

    lockScreen.classList.add("hidden");
    appRoot.classList.remove("hidden");
  }

  async function unlockWithKey(aesKey) {
    const manifestBytes = await decryptVaultBytes(kdfConfig.manifest, { key: aesKey, signal: sessionRequest.signal, cache: false });
    const data = JSON.parse(new TextDecoder("utf-8").decode(manifestBytes));
    masterAesKey = aesKey;
    renderWorkbench(data);
  }

  function lockOut() {
    sessionRequest.abort();
    sessionRequest = new AbortController();
    masterAesKey = null;
    manifestData = null;
    releasePreviewTabs(true);
    for (const el of [statsContainer, scenarioGrid, filterPills, sectionsHost, localNotesEl]) el.replaceChildren();
    searchInput.oninput = null;
    searchInput.value = "";
    currentFilter = "all";
    bytesCache.clear();
    cachedBytes = 0;
    for (const [url, timer] of downloadUrls) {
      clearTimeout(timer);
      URL.revokeObjectURL(url);
    }
    downloadUrls.clear();
    sessionStorage.removeItem(SESSION_KEY_STORAGE);
    closeModal();
    pwInput.value = "";
    appRoot.classList.add("hidden");
    lockScreen.classList.remove("hidden");
  }

  pwToggle.addEventListener("click", () => {
    const isPw = pwInput.type === "password";
    pwInput.type = isPw ? "text" : "password";
    pwToggle.textContent = isPw ? "隐藏" : "显示";
  });

  lockOutBtn.addEventListener("click", lockOut);

  lockForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const password = pwInput.value;
    if (!password) {
      lockError.textContent = "请输入访问密码。";
      lockError.classList.remove("hidden");
      return;
    }
    lockError.classList.add("hidden");
    const unlockSignal = sessionRequest.signal;
    unlockBtn.disabled = true;
    unlockBtn.textContent = "正在派生密钥并解密...";
    try {
      const key = await deriveAesKeyFromPassword(password);
      await unlockWithKey(key);
      pwInput.value = "";
      if (rememberCheck.checked) {
        const jwk = await crypto.subtle.exportKey("jwk", key);
        if (unlockSignal.aborted) return;
        sessionStorage.setItem(SESSION_KEY_STORAGE, JSON.stringify({ salt: kdfConfig.salt, jwk }));
      } else {
        sessionStorage.removeItem(SESSION_KEY_STORAGE);
      }
    } catch {
      if (unlockSignal.aborted) return;
      lockError.textContent = "密码不正确，无法解密工作台索引。请核对大小写后重试。";
      lockError.classList.remove("hidden");
      pwInput.select();
    } finally {
      unlockBtn.disabled = false;
      unlockBtn.textContent = "解锁工作台";
    }
  });

  // Restore session key if present inside the active tab
  (async () => {
    const rawJwk = sessionStorage.getItem(SESSION_KEY_STORAGE);
    if (!rawJwk) return;
    try {
      const { salt, jwk } = JSON.parse(rawJwk);
      if (salt !== kdfConfig.salt) throw new Error("密钥版本已更新。");
      const key = await crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "AES-GCM" },
        true,
        ["encrypt", "decrypt"],
      );
      await unlockWithKey(key);
    } catch {
      sessionStorage.removeItem(SESSION_KEY_STORAGE);
    }
  })();
})();
