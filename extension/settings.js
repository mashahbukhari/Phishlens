/**
 * PhishLens - Settings Controller
 * Manages Automatic Protection and Backend API Service settings in browser storage.
 */

const DEFAULT_BACKEND_URL = "http://127.0.0.1:5000";

document.addEventListener("DOMContentLoaded", () => {
  const backendUrlInput = document.getElementById("input-backend-url");
  const autoScanCheckbox = document.getElementById("chk-auto-scan");
  const autoScanStatus = document.getElementById("auto-scan-status");
  const btnTestConn = document.getElementById("btn-test-conn");
  const btnSave = document.getElementById("btn-save");
  const connStatus = document.getElementById("connection-status");
  const saveStatus = document.getElementById("save-status");

  let saveTimer = null;

  function renderAutoScanStatus(isEnabled) {
    if (!autoScanStatus) return;
    if (isEnabled) {
      autoScanStatus.textContent = "Enabled";
      autoScanStatus.className = "status-pill status-pill-enabled";
    } else {
      autoScanStatus.textContent = "Disabled";
      autoScanStatus.className = "status-pill status-pill-disabled";
    }
  }

  function normalizeBackendUrl(raw) {
    const trimmed = (raw || "").trim().replace(/\/+$/, "");
    if (!trimmed) {
      return { valid: true, url: DEFAULT_BACKEND_URL };
    }
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return { valid: false, error: "Backend URL must start with http:// or https://." };
      }
      if (!parsed.hostname) {
        return { valid: false, error: "Please enter a valid host address." };
      }
      return { valid: true, url: trimmed };
    } catch (e) {
      return { valid: false, error: "Invalid URL format. Example: http://127.0.0.1:5000" };
    }
  }

  function showMsg(el, text, className) {
    if (!el) return;
    el.className = `status-msg ${className}`.trim();
    el.textContent = text;
    el.style.display = "block";
  }

  // Load saved settings
  chrome.storage?.sync?.get(["backendUrl", "autoScanEnabled"], (res) => {
    const savedUrl = res?.backendUrl || DEFAULT_BACKEND_URL;
    const isAutoEnabled = res?.autoScanEnabled !== undefined ? !!res.autoScanEnabled : true;
    backendUrlInput.value = savedUrl;
    autoScanCheckbox.checked = isAutoEnabled;
    renderAutoScanStatus(isAutoEnabled);
  });

  // Keep Settings page synchronized if storage changes externally
  chrome.storage?.onChanged?.addListener((changes, area) => {
    if (area !== "sync") return;
    if (changes.autoScanEnabled !== undefined) {
      const nextAuto = !!changes.autoScanEnabled.newValue;
      autoScanCheckbox.checked = nextAuto;
      renderAutoScanStatus(nextAuto);
    }
    if (changes.backendUrl !== undefined) {
      backendUrlInput.value = changes.backendUrl.newValue || DEFAULT_BACKEND_URL;
    }
  });

  // Immediately update Automatic Protection status and persist when toggled
  autoScanCheckbox?.addEventListener("change", () => {
    const isEnabled = !!autoScanCheckbox.checked;
    renderAutoScanStatus(isEnabled);

    chrome.storage?.sync?.set({ autoScanEnabled: isEnabled }, () => {
      if (chrome.runtime?.lastError) {
        showMsg(saveStatus, `Could not update setting: ${chrome.runtime.lastError.message}`, "status-err");
        return;
      }
      showMsg(
        saveStatus,
        isEnabled ? "Automatic Protection enabled." : "Automatic Protection disabled.",
        "status-ok"
      );
      if (saveTimer) clearTimeout(saveTimer);
      saveTimer = setTimeout(() => {
        saveStatus.style.display = "none";
      }, 2500);
    });
  });

  // Test backend connection
  btnTestConn?.addEventListener("click", async () => {
    const check = normalizeBackendUrl(backendUrlInput.value);
    if (!check.valid) {
      showMsg(connStatus, check.error, "status-err");
      return;
    }

    const targetUrl = check.url;
    btnTestConn.disabled = true;
    showMsg(connStatus, "Testing connection to backend service...", "status-info");

    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 5000);
      const response = await fetch(`${targetUrl}/api/health`, {
        method: "GET",
        signal: controller.signal
      });
      clearTimeout(timeoutId);

      if (!response.ok) {
        throw new Error(`Server returned HTTP ${response.status}`);
      }

      const data = await response.json();
      if (data.status === "online" && data.model_loaded) {
        showMsg(
          connStatus,
          "Connected to PhishLens Backend — LightGBM Model Ready.",
          "status-ok"
        );
      } else {
        showMsg(connStatus, "Backend responded, but the detection model is not loaded.", "status-err");
      }
    } catch (err) {
      const reason = err.name === "AbortError" ? "Connection timed out" : err.message;
      showMsg(
        connStatus,
        `Connection failed (${reason}). Make sure the backend server is running at ${targetUrl}.`,
        "status-err"
      );
    } finally {
      btnTestConn.disabled = false;
    }
  });

  // Save settings
  btnSave?.addEventListener("click", () => {
    const check = normalizeBackendUrl(backendUrlInput.value);
    if (!check.valid) {
      showMsg(saveStatus, check.error, "status-err");
      return;
    }

    const backendUrl = check.url;
    const autoScan = !!autoScanCheckbox.checked;
    backendUrlInput.value = backendUrl;
    renderAutoScanStatus(autoScan);

    chrome.storage?.sync?.set(
      {
        backendUrl: backendUrl,
        autoScanEnabled: autoScan
      },
      () => {
        if (chrome.runtime?.lastError) {
          showMsg(saveStatus, `Failed to save settings: ${chrome.runtime.lastError.message}`, "status-err");
          return;
        }
        showMsg(saveStatus, "Settings saved.", "status-ok");
        if (saveTimer) clearTimeout(saveTimer);
        saveTimer = setTimeout(() => {
          saveStatus.style.display = "none";
        }, 3000);
      }
    );
  });
});
