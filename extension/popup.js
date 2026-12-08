/**
 * PhishLens - Modern Security Popup Controller
 * Connects tab status, autonomous navigation protection, and real-time ML diagnostics.
 */

document.addEventListener("DOMContentLoaded", async () => {
  // UI Elements
  const connectionPill = document.getElementById("connection-status-pill");
  const connectionText = document.getElementById("connection-status-text");
  const btnSettings = document.getElementById("btn-open-settings");
  const autoProtectionBadge = document.getElementById("auto-protection-badge");
  const autoScanHint = document.getElementById("auto-scan-hint");

  const targetDomainEl = document.getElementById("target-domain");
  const targetFullUrlEl = document.getElementById("target-full-url");
  const protocolPill = document.getElementById("protocol-pill");

  const stateScanning = document.getElementById("state-scanning");
  const stateUnavailable = document.getElementById("state-unavailable");

  const verdictBlock = document.getElementById("verdict-block");
  const verdictBadge = document.getElementById("verdict-badge");
  const riskScoreDisplay = document.getElementById("risk-score-display");
  const verdictSummary = document.getElementById("verdict-summary");

  const checkStructure = document.getElementById("check-val-structure");
  const checkDomain = document.getElementById("check-val-domain");
  const checkHttps = document.getElementById("check-val-https");
  const checkEntropy = document.getElementById("check-val-entropy");
  const checkForms = document.getElementById("check-val-forms");

  const checkDescStructure = document.getElementById("check-desc-structure");
  const checkDescDomain = document.getElementById("check-desc-domain");
  const checkDescHttps = document.getElementById("check-desc-https");
  const checkDescEntropy = document.getElementById("check-desc-entropy");
  const checkDescForms = document.getElementById("check-desc-forms");

  const reasonsList = document.getElementById("reasons-list");
  const btnManualScan = document.getElementById("btn-manual-scan");
  const btnScanLabel = document.getElementById("btn-scan-label");

  // Manual URL Testing Elements
  const manualUrlInput = document.getElementById("manual-url-input");
  const btnCheckUrl = document.getElementById("btn-check-url");
  const checkBtnText = document.getElementById("check-btn-text");
  const checkBtnSpinner = document.getElementById("check-btn-spinner");
  const testErrorMsg = document.getElementById("test-error-msg");
  const testModeBadge = document.getElementById("test-mode-badge");
  const targetSectionLabel = document.getElementById("target-section-label");
  const viewActiveTabRow = document.getElementById("view-active-tab-row");
  const btnRestoreActiveTab = document.getElementById("btn-restore-active-tab");

  let activeTab = null;
  let lastActiveTabState = null;

  /**
   * Helper to extract the genuine original website URL even if the active tab
   * is currently displaying the internal warning.html page or wrapped in an extension URL.
   */
  function extractEffectiveUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return "";
    const trimmed = rawUrl.trim();
    if (trimmed.includes("warning.html")) {
      try {
        const parsed = new URL(trimmed);
        const embedded = parsed.searchParams.get("url");
        if (embedded) {
          return embedded;
        }
      } catch (e) {
        const match = trimmed.match(/[?&]url=([^&]+)/);
        if (match && match[1]) {
          try {
            return decodeURIComponent(match[1]);
          } catch (e2) {
            return match[1];
          }
        }
      }
    }
    return trimmed;
  }

  /**
   * Checks whether a URL is an internal or non-inspectable browser scheme.
   * Note: warning.html is intentionally NOT treated as a generic system page
   * because it wraps an original website threat.
   */
  function isSystemInternalUrl(url) {
    if (!url || typeof url !== "string") return true;
    const clean = url.trim().toLowerCase();
    if (clean.includes("warning.html")) return false;
    return (
      clean.startsWith("edge://") ||
      clean.startsWith("chrome://") ||
      clean.startsWith("chrome-extension://") ||
      clean.startsWith("about:") ||
      clean.startsWith("devtools://") ||
      clean.startsWith("view-source:") ||
      clean.startsWith("data:") ||
      clean.startsWith("blob:") ||
      clean.startsWith("javascript:")
    );
  }

  // 1. Settings navigation
  btnSettings?.addEventListener("click", () => {
    if (chrome.runtime?.openOptionsPage) {
      chrome.runtime.openOptionsPage();
    } else {
      window.open(chrome.runtime.getURL("settings.html"));
    }
  });

  // 2. Query active browser tab
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tabs && tabs.length > 0) {
      activeTab = tabs[0];
      const initialEffectiveUrl = extractEffectiveUrl(activeTab.url || "");
      populateTabUrl(initialEffectiveUrl);
    } else {
      targetDomainEl.textContent = "No active tab detected";
      targetFullUrlEl.textContent = "";
      btnManualScan.disabled = true;
      return;
    }
  } catch (err) {
    targetDomainEl.textContent = "Error detecting tab";
    targetFullUrlEl.textContent = err.message;
    return;
  }

  // 3. Request current tab evaluated status from background service worker
  chrome.runtime.sendMessage(
    {
      action: "GET_TAB_STATUS",
      tabId: activeTab.id,
      currentTabUrl: activeTab.url
    },
    (response) => {
      if (chrome.runtime.lastError || !response) {
        setOfflineState("Protection service initializing...");
        return;
      }

      // Sync read-only Automatic Protection status
      const isAuto = !!response.autoScanEnabled;
      updateAutoScanHint(isAuto);

      const state = response.tabState;
      if (state) {
        lastActiveTabState = state;
        if (state.url) {
          populateTabUrl(extractEffectiveUrl(state.url));
        }
        if (state.status === "SCANNING") {
          showScanningState();
        } else if (state.status === "UNAVAILABLE") {
          setOfflineState(state.error);
        } else {
          renderVerdict(state);
        }
      } else {
        // Not yet scanned in background
        const effectiveUrl = extractEffectiveUrl(activeTab.url);
        if (isAuto && effectiveUrl && !isSystemInternalUrl(effectiveUrl) && (effectiveUrl.startsWith("http://") || effectiveUrl.startsWith("https://"))) {
          triggerScan();
        } else {
          setNeutralReadyState();
        }
      }
    }
  );

  // 4. Manual URL Testing Handler
  async function testEnteredUrl() {
    testErrorMsg.classList.add("hidden");
    testErrorMsg.textContent = "";

    const rawInput = manualUrlInput?.value?.trim() || "";
    if (!rawInput) {
      testErrorMsg.textContent = "Please enter or paste a website URL to test.";
      testErrorMsg.classList.remove("hidden");
      manualUrlInput?.focus();
      return;
    }

    // Input validation & scheme normalization
    let normalized = rawInput;
    if (!/^https?:\/\//i.test(normalized) && !/^ftp:\/\//i.test(normalized)) {
      // Check if user entered an unsupported protocol like javascript:, chrome:, edge:, file:
      if (/^[a-zA-Z0-9+.-]+:/.test(normalized) && !normalized.includes(".")) {
        testErrorMsg.textContent = "Unsupported protocol. Please enter a valid web URL (e.g. http://www.qa1am.com).";
        testErrorMsg.classList.remove("hidden");
        return;
      }
      // Auto-prepend http:// if no protocol is given
      normalized = "http://" + normalized;
    }

    // Basic validity parse check
    try {
      const parsed = new URL(normalized);
      if (!parsed.hostname) {
        testErrorMsg.textContent = "URL must contain a valid domain name.";
        testErrorMsg.classList.remove("hidden");
        return;
      }
    } catch (e) {
      testErrorMsg.textContent = "Invalid URL syntax. Please check the URL and try again.";
      testErrorMsg.classList.remove("hidden");
      return;
    }

    // Set UI loading state
    btnCheckUrl.disabled = true;
    checkBtnText.textContent = "Checking...";
    checkBtnSpinner.classList.remove("hidden");
    showScanningState();

    // Update URL preview for tested URL
    populateTabUrl(normalized);
    if (targetSectionLabel) targetSectionLabel.textContent = "TESTED URL";
    testModeBadge?.classList.remove("hidden");
    viewActiveTabRow?.classList.remove("hidden");

    chrome.runtime.sendMessage(
      {
        action: "TEST_CUSTOM_URL",
        url: normalized
      },
      (res) => {
        btnCheckUrl.disabled = false;
        checkBtnText.textContent = "Check URL";
        checkBtnSpinner.classList.add("hidden");
        hideScanningState();

        if (chrome.runtime.lastError || !res || !res.success) {
          const err = res?.error || "Could not connect to PhishLens ML backend.";
          testErrorMsg.textContent = err;
          testErrorMsg.classList.remove("hidden");
          setOfflineState(err);
          return;
        }

        renderVerdict(res.state);
      }
    );
  }

  btnCheckUrl?.addEventListener("click", testEnteredUrl);
  manualUrlInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      testEnteredUrl();
    }
  });

  // Return to Active Tab Scan
  btnRestoreActiveTab?.addEventListener("click", () => {
    if (manualUrlInput) manualUrlInput.value = "";
    testErrorMsg.classList.add("hidden");
    testModeBadge?.classList.add("hidden");
    viewActiveTabRow?.classList.add("hidden");
    if (targetSectionLabel) targetSectionLabel.textContent = "ACTIVE WEBSITE";

    if (activeTab && activeTab.url) {
      const effectiveUrl = extractEffectiveUrl(lastActiveTabState?.url || activeTab.url);
      populateTabUrl(effectiveUrl);
      if (lastActiveTabState) {
        renderVerdict(lastActiveTabState);
      } else {
        triggerScan();
      }
    }
  });

  // 5. Synchronize read-only Automatic Protection status when changed in Settings
  chrome.storage?.onChanged?.addListener((changes, area) => {
    if (area === "sync" && changes.autoScanEnabled !== undefined) {
      updateAutoScanHint(!!changes.autoScanEnabled.newValue);
    }
  });

  // 6. Manual Scan Again Button
  btnManualScan?.addEventListener("click", () => {
    triggerScan();
  });

  /**
   * Updates target URL display and protocol tag
   */
  function populateTabUrl(rawUrl) {
    const effectiveUrl = extractEffectiveUrl(rawUrl);

    if (!effectiveUrl) {
      targetDomainEl.textContent = "Empty Page";
      targetFullUrlEl.textContent = "No URL available";
      protocolPill.textContent = "NONE";
      protocolPill.className = "protocol-tag";
      btnManualScan.disabled = true;
      return;
    }

    if (isSystemInternalUrl(effectiveUrl)) {
      targetDomainEl.textContent = "Internal Browser Page";
      targetFullUrlEl.textContent = effectiveUrl;
      protocolPill.textContent = "SYSTEM";
      protocolPill.className = "protocol-tag";
      btnManualScan.disabled = true;
      btnScanLabel.textContent = "System Protected";
      setNeutralReadyState("Internal browser system pages cannot be scanned.");
      return;
    }

    // Display the genuine target URL (not warning.html or chrome-extension://)
    targetFullUrlEl.textContent = effectiveUrl;

    try {
      const parsed = new URL(effectiveUrl);
      targetDomainEl.textContent = parsed.hostname || "Unknown Host";

      if (parsed.protocol === "https:") {
        protocolPill.textContent = "HTTPS";
        protocolPill.className = "protocol-tag secure";
      } else if (parsed.protocol === "http:") {
        protocolPill.textContent = "HTTP";
        protocolPill.className = "protocol-tag insecure";
      } else {
        protocolPill.textContent = parsed.protocol.replace(":", "").toUpperCase();
        protocolPill.className = "protocol-tag";
      }
      btnManualScan.disabled = false;
    } catch (e) {
      targetDomainEl.textContent = effectiveUrl;
      btnManualScan.disabled = false;
    }
  }

  function updateAutoScanHint(isEnabled) {
    if (autoProtectionBadge) {
      autoProtectionBadge.textContent = isEnabled ? "ACTIVE" : "DISABLED";
      autoProtectionBadge.className = isEnabled
        ? "auto-status-pill auto-status-active"
        : "auto-status-pill auto-status-disabled";
    }
    if (autoScanHint) {
      autoScanHint.textContent = isEnabled
        ? "Automatic scanning enabled • Manage in Settings"
        : "Manual scanning only • Enable in Settings";
    }
  }

  function showScanningState() {
    stateScanning.classList.remove("hidden");
    stateUnavailable.classList.add("hidden");
    btnManualScan.disabled = true;
    btnScanLabel.textContent = "Scanning...";
  }

  function hideScanningState() {
    stateScanning.classList.add("hidden");
    btnManualScan.disabled = false;
    btnScanLabel.textContent = "Scan Again";
  }

  function setOfflineState(errorMsg) {
    hideScanningState();
    stateUnavailable.classList.remove("hidden");
    connectionPill.className = "status-indicator-pill pill-offline";
    connectionText.textContent = "Offline";

    verdictBlock.className = "verdict-block verdict-neutral";
    verdictBadge.textContent = "UNAVAILABLE";
    verdictBadge.style.color = "#858B87";
    riskScoreDisplay.textContent = "--";
    verdictSummary.textContent = "Protection Unavailable: Backend server is offline or unreachable.";

    reasonsList.innerHTML = `<li>Ensure PhishLens backend is running: <code>python -m backend.app</code></li>`;
  }

  function setNeutralReadyState(msg = "Click 'Scan Again' to evaluate website.") {
    hideScanningState();
    stateUnavailable.classList.add("hidden");
    verdictBlock.className = "verdict-block verdict-neutral";
    verdictBadge.textContent = "STANDBY";
    riskScoreDisplay.textContent = "--";
    verdictSummary.textContent = msg;
    reasonsList.innerHTML = "<li>Ready for evaluation.</li>";
  }

  /**
   * Executes a complete scan (extracts client DOM features if available, then calls backend)
   */
  async function triggerScan() {
    if (!activeTab) return;
    const targetUrl = extractEffectiveUrl(lastActiveTabState?.url || activeTab.url || "");
    if (!targetUrl || isSystemInternalUrl(targetUrl)) {
      return;
    }

    showScanningState();

    // 1. Try collecting safe DOM features from content script
    let domFeatures = null;
    try {
      domFeatures = await new Promise((resolve) => {
        chrome.tabs.sendMessage(activeTab.id, { action: "EXTRACT_PAGE_FEATURES" }, (res) => {
          if (chrome.runtime.lastError || !res) {
            resolve(null);
          } else {
            resolve(res.features);
          }
        });
      });
    } catch (e) {
      domFeatures = null;
    }

    // 2. Dispatch to background worker
    chrome.runtime.sendMessage(
      {
        action: "TRIGGER_MANUAL_SCAN",
        tabId: activeTab.id,
        url: targetUrl,
        webpageFeatures: domFeatures
      },
      (res) => {
        hideScanningState();

        if (chrome.runtime.lastError || !res || !res.success) {
          setOfflineState(res?.error || "Could not connect to backend.");
          return;
        }

        renderVerdict(res.state);
      }
    );
  }

  /**
   * Renders the evaluated security verdict and individual checks
   */
  function renderVerdict(state) {
    hideScanningState();

    if (!state || state.status === "UNAVAILABLE") {
      setOfflineState(state?.error || "Backend unreachable.");
      return;
    }

    // Ensure displayed target URL is updated to the genuine evaluated URL
    if (state.url) {
      populateTabUrl(state.url);
    }

    // Set connection status to active
    connectionPill.className = "status-indicator-pill pill-online";
    connectionText.textContent = "Active";
    stateUnavailable.classList.add("hidden");

    const status = state.status || "LEGITIMATE";
    const risk = state.risk_score !== undefined ? Math.round(state.risk_score) : 0;
    const checks = state.checks || {};

    // 1. Primary Verdict Block
    riskScoreDisplay.textContent = risk;
    verdictBadge.textContent = status;

    if (status === "LEGITIMATE" || status === "BYPASSED") {
      verdictBlock.className = "verdict-block verdict-legitimate";
    } else if (status === "SUSPICIOUS") {
      verdictBlock.className = "verdict-block verdict-suspicious";
    } else if (status === "PHISHING") {
      verdictBlock.className = "verdict-block verdict-phishing";
    }

    verdictSummary.textContent = simplifySecuritySummary(state.summary, state);

    // 2. Diagnostics Checks Rows
    applyCheckRow(checkStructure, checkDescStructure, checks.url_structure, "Normal", "The web address follows a standard format.");
    applyCheckRow(checkDomain, checkDescDomain, checks.domain_similarity, "Verified Domain", "The domain resolves normally and does not mimic a known brand.");
    applyCheckRow(checkHttps, checkDescHttps, checks.https, "HTTPS Encrypted", "Your connection to this website is encrypted.");
    applyCheckRow(checkEntropy, checkDescEntropy, checks.entropy, "Normal", "The web address uses ordinary, readable characters.");
    applyCheckRow(checkForms, checkDescForms, checks.form_safety, "Not Checked Yet", "Page content wasn't inspected yet; this result is based on the web address alone.");

    // 3. Reasons List (built dynamically from actual scan results)
    reasonsList.innerHTML = "";
    const naturalReasons = buildNaturalEvaluationReasons(state);
    naturalReasons.forEach((line) => {
      const li = document.createElement("li");
      li.textContent = line;
      reasonsList.appendChild(li);
    });
  }

  /**
   * Builds 1-3 concise, human-friendly explanations strictly grounded in the actual scan results.
   */
  function buildNaturalEvaluationReasons(state) {
    const status = (state.status || "LEGITIMATE").toUpperCase();
    const checks = state.checks || {};
    const data = state.data || {};
    const urlMetrics = data.url_metrics || {};
    const domainVerif = data.domain_verification || {};
    const rawReasons = Array.isArray(state.reasons) ? state.reasons : [];

    // 1. User-authorized temporary bypass
    if (status === "BYPASSED" || state.bypassed) {
      return [
        "You chose to proceed past the warning for this tab. Be cautious before entering passwords or personal details."
      ];
    }

    // 2. Legitimate websites: reflect actual positive checks and any limitations honestly
    if (status === "LEGITIMATE") {
      const lines = [];
      if (state.redirectedFromHost) {
        const destHost = state.actualDestinationHost || "";
        lines.push(
          destHost
            ? `You were redirected from ${state.redirectedFromHost} to ${destHost}. PhishLens inspected this new destination separately.`
            : `You were redirected from ${state.redirectedFromHost}. PhishLens inspected this new destination separately.`
        );
      }
      const isHttps = checks.https ? checks.https.status === "pass" : (urlMetrics.has_https !== false);
      const isOfficial = checks.domain_similarity && typeof checks.domain_similarity.label === "string" && checks.domain_similarity.label.startsWith("Official ");
      const officialName = isOfficial ? checks.domain_similarity.label.replace(/^Official\s+/, "").trim() : "";

      if (isOfficial) {
        lines.push(
          isHttps
            ? `This address matches the official ${officialName} domain and uses an encrypted HTTPS connection.`
            : `This address matches the official ${officialName} domain, though the connection is not encrypted (HTTP).`
        );
      } else if (isHttps) {
        const dnsNote = domainVerif.verified === true ? "the domain resolves normally" : "the domain shows no impersonation signs";
        lines.push(`Your connection to this website is encrypted (HTTPS), ${dnsNote}, and the web address matches ordinary patterns.`);
      } else {
        lines.push("The domain and web address look normal, but your connection is unencrypted (HTTP), so avoid entering sensitive information.");
      }

      // Page & form check outcome (only report what was actually evaluated)
      const formLabel = checks.form_safety?.label || "";
      const formStatus = checks.form_safety?.status || "n/a";
      if (formStatus === "n/a" || /not (checked|loaded)/i.test(formLabel)) {
        lines.push("Page content and forms were not inspected yet, so this score is based on the web address alone.");
      } else if (/no login forms/i.test(formLabel)) {
        lines.push("No login forms were found on this page.");
      } else if (/login form|form\(s\)/i.test(formLabel)) {
        lines.push("The login form on this page submits back to the same website.");
      }

      // Careful, non-alarmist high-entropy note ONLY if entropy is actually high
      const entropyVal = typeof urlMetrics.url_entropy === "number" ? urlMetrics.url_entropy : 0;
      const isHighEntropy = entropyVal > 4.7 || /high/i.test(checks.entropy?.label || "");
      if (isHighEntropy) {
        lines.push("The URL has long or random-looking characters (common for page IDs or parameters), which does not indicate phishing by itself.");
      }

      return lines.slice(0, 3);
    }

    // 3. Suspicious or Phishing websites: explain the specific triggered indicators clearly
    const explained = [];
    const seen = new Set();

    if (state.redirectedFromHost) {
      const destHost = state.actualDestinationHost || "";
      const redirectLine = destHost
        ? `You were redirected from ${state.redirectedFromHost} to ${destHost}. PhishLens inspected this new destination separately.`
        : `You were redirected from ${state.redirectedFromHost}. PhishLens inspected this new destination separately.`;
      seen.add(redirectLine);
      explained.push(redirectLine);
    }

    // Filter out low-ML informational filler when specific heuristic threats already explain the score
    const hasSpecificThreat = rawReasons.some((r) => typeof r === "string" && !r.startsWith("Machine Learning URL Analysis:") && !r.startsWith("Verified official "));

    rawReasons.forEach((r) => {
      if (!r || typeof r !== "string") return;
      const trimmed = r.trim();
      if (hasSpecificThreat && trimmed.startsWith("Machine Learning URL Analysis:") && /low phishing probability|low statistical anomaly|baseline lexical structure/i.test(trimmed)) {
        return;
      }
      if (trimmed.startsWith("Verified official ")) return;

      const text = simplifySecurityExplanation(trimmed);
      if (text && !seen.has(text)) {
        seen.add(text);
        explained.push(text);
      }
    });

    if (explained.length === 0) {
      if (status === "PHISHING") {
        explained.push("This web address shows strong phishing characteristics. Do not enter passwords or personal information here.");
      } else {
        explained.push("This web address shows unusual patterns that could not be verified as safe. Double-check the address before entering any information.");
      }
    }

    return explained.slice(0, 3);
  }

  /**
   * Rewrites technical security explanations into simple, natural, human-friendly English.
   */
  function simplifySecurityExplanation(raw) {
    if (!raw || typeof raw !== "string") return "";
    const trimmed = raw.trim();

    // 1. Direct short inputs
    if (/^brand impersonation detected/i.test(trimmed)) {
      return "This website appears to be imitating a trusted company.";
    }
    if (/^suspicious hostname similarity/i.test(trimmed)) {
      return "This domain name looks closely modeled on a real website.";
    }
    if (/^url contains deceptive user information/i.test(trimmed)) {
      return "This link disguises its real website address.";
    }
    if (/^unverified domain/i.test(trimmed)) {
      return "We could not confirm that this domain belongs to an active, verified website.";
    }
    if (/^suspicious url patterns/i.test(trimmed)) {
      return "This web address contains patterns commonly used in phishing links.";
    }

    // 2. Deceptive URL userinfo (@ symbol deception)
    if (trimmed.startsWith("Deceptive URL Userinfo:") || trimmed.startsWith("Suspicious URL Userinfo:")) {
      const hostMatch = trimmed.match(/destination host \('([^']+)'\)/i);
      const prefixMatch = trimmed.match(/prefix credentials \('([^']+)'\)/i);
      if (hostMatch && prefixMatch) {
        return `This link uses an '@' symbol to hide its real destination ('${hostMatch[1]}') behind '${prefixMatch[1]}'. Opening it takes you to '${hostMatch[1]}'.`;
      }
      return "This link uses an '@' symbol to disguise where it actually leads. Do not enter login details here.";
    }

    // 3. Typosquatting / Lookalike spelling
    if (trimmed.startsWith("Possible typosquatting:")) {
      const cleanDetails = trimmed.replace(/^Possible typosquatting:\s*/i, "");
      const lowerStart = cleanDetails ? cleanDetails.charAt(0).toLowerCase() + cleanDetails.slice(1) : "the domain closely resembles a well-known brand.";
      return `This domain looks like a lookalike address—${lowerStart}`;
    }

    // 4. Brand token / Brand impersonation in domain, subdomain or path
    if (trimmed.startsWith("Brand Token Imitation:") || trimmed.startsWith("Brand Token in Subdomain:") || trimmed.startsWith("Brand Impersonation in Path:")) {
      const brandMatch = trimmed.match(/protected brand '([^']+)'/i) || trimmed.match(/targets '([^']+)'/i);
      const brandName = brandMatch ? brandMatch[1] : "a well-known service";
      return `This address uses ${brandName}'s name on an unrelated domain, which is a common sign of impersonation.`;
    }

    // 5. Punycode homograph attack
    if (trimmed.startsWith("Punycode homograph attack")) {
      return "This domain uses lookalike non-Latin characters to mimic a familiar website name.";
    }

    // 6. Domain verification / DNS warning
    if (trimmed.startsWith("Domain Verification Warning:") || trimmed.startsWith("Domain Verification:") || trimmed.startsWith("Heuristic Rule - Domain Verification:")) {
      return "We could not find an active public DNS record for this domain, so we cannot verify that it is genuine.";
    }

    // 7. Raw IP address host
    if (trimmed.startsWith("Heuristic Rule - Raw IP Hostname:") || trimmed.startsWith("Host uses raw numeric IP")) {
      return "This link goes directly to a numeric IP address instead of a registered domain name, which is unusual for legitimate services.";
    }

    // 8. Suspicious domain / subdomain / syntax patterns
    if (trimmed.startsWith("Heuristic Rule - Suspicious Domain Keywords:")) {
      const kwMatch = trimmed.match(/\('([^']+)'\)/);
      if (kwMatch) {
        return `The website's domain contains security or account wording ('${kwMatch[1]}') commonly used in phishing attempts.`;
      }
      return "The website's domain contains patterns commonly used in phishing attempts.";
    }
    if (trimmed.startsWith("Heuristic Rule - Deceptive Subdomain:")) {
      const subMatch = trimmed.match(/subdomain '([^']+)'/i);
      if (subMatch) {
        return `The subdomain ('${subMatch[1]}') uses login or account wording on an unverified host to appear trustworthy.`;
      }
      return "The subdomain uses account or security wording on an unverified host.";
    }
    if (trimmed.startsWith("Heuristic Rule - Suspicious Domain Syntax:") || trimmed.startsWith("Heuristic Rule - Anomalous Domain Syntax:") || trimmed.startsWith("Heuristic Rule - Deceptive Hostname Pattern:")) {
      return "The website's domain contains unusual spelling or character patterns commonly seen in phishing domains.";
    }

    // 9. Query/redirect & path rules
    if (trimmed.startsWith("Heuristic Rule - Suspicious Query/Redirect:")) {
      return "This link includes redirect or session parameters that may forward you to another site.";
    }
    if (trimmed.startsWith("Heuristic Rule - Sensitive Action Path:")) {
      const pathMatch = trimmed.match(/\('([^']+)'\)/);
      const pathStr = pathMatch ? ` ('${pathMatch[1]}')` : "";
      return `The page path${pathStr} asks for login or account verification alongside other suspicious signs.`;
    }
    if (trimmed.startsWith("Heuristic Rule - Suspicious Document Path:")) {
      const pathMatch = trimmed.match(/\('([^']+)'\)/);
      const pathStr = pathMatch ? ` ('${pathMatch[1]}')` : "";
      return `The path${pathStr} mimics a shared document link on an unverified or suspicious domain.`;
    }
    if (trimmed.startsWith("Heuristic Rule - High Keyword Density:")) {
      return "This link stacks multiple login, account, or security terms in a pattern often seen in phishing URLs.";
    }

    // 10. Webpage DOM findings
    if (/external third-party domain/i.test(trimmed)) {
      return "A password form on this page sends your login details to a different website.";
    }
    if (trimmed.startsWith("Identity Mismatch:")) {
      return "The page title claims to be a different company than the website's actual domain.";
    }

    // 11. Machine Learning URL Analysis
    if (trimmed.startsWith("Machine Learning URL Analysis:")) {
      const pctMatch = trimmed.match(/\((\d+(?:\.\d+)?)%/);
      const pctStr = pctMatch ? ` (${pctMatch[1]}% risk)` : "";
      if (/high statistical resemblance/i.test(trimmed)) {
        return `Our URL model flagged strong phishing patterns in this web address${pctStr}.`;
      }
      if (/moderate anomaly/i.test(trimmed)) {
        return `Our URL model noticed unusual patterns in this web address${pctStr}.`;
      }
      if (/legitimate website standards/i.test(trimmed) || /conform to/i.test(trimmed)) {
        return "The web address matches normal website patterns.";
      }
      return "The web address itself looked normal, but other security checks raised warnings.";
    }

    // 12. Unencrypted connection
    if (trimmed.startsWith("Unencrypted Connection:") || trimmed.startsWith("Heuristic Rule - Unencrypted Connection:")) {
      return "Your connection is not encrypted (HTTP), so anything you type could be intercepted.";
    }

    // 13. Verified official domains
    if (trimmed.startsWith("Verified official portal for")) {
      const portalName = trimmed.replace("Verified official portal for", "").replace(/[.,]$/, "").trim();
      return `Matches the official ${portalName} portal.`;
    }
    if (trimmed.startsWith("Verified official domain for")) {
      const domainName = trimmed.replace("Verified official domain for", "").replace(/[.,]$/, "").trim();
      return `Matches the official ${domainName} website.`;
    }

    if (trimmed.startsWith("Heuristic Rule - ")) {
      return trimmed.replace(/^Heuristic Rule -\s*[^:]+:\s*/, "");
    }

    return trimmed;
  }

  /**
   * Produces a concise, natural verdict summary grounded in the actual scan state.
   */
  function simplifySecuritySummary(summary, state = null) {
    if (state) {
      const status = (state.status || "").toUpperCase();
      const checks = state.checks || {};
      const domainVerif = state.data?.domain_verification || {};

      if (status === "BYPASSED" || state.bypassed) {
        return "Temporary access allowed for this tab.";
      }
      if (status === "LEGITIMATE") {
        const isHttps = checks.https ? checks.https.status === "pass" : true;
        const isOfficial = checks.domain_similarity?.label?.startsWith("Official ");
        if (isOfficial) {
          const brand = checks.domain_similarity.label.replace(/^Official\s+/, "");
          return isHttps
            ? `Looks safe. This is the official ${brand} domain.`
            : `Official ${brand} domain, though this page is using unencrypted HTTP.`;
        }
        if (!isHttps) {
          return "No phishing signs found, though this site does not use HTTPS encryption.";
        }
        const domChecked = checks.form_safety && checks.form_safety.status !== "n/a";
        return domChecked
          ? "Looks safe based on both the web address and page checks."
          : "Looks safe based on the web address checks.";
      }
      if (status === "SUSPICIOUS") {
        if (domainVerif.verified === false) {
          return "This domain could not be verified. Be careful before sharing any information.";
        }
        return "Be careful. This website shows suspicious signs and may not be genuine.";
      }
      if (status === "PHISHING") {
        return "High risk. Avoid entering passwords, payment details, or personal information here.";
      }
    }

    if (!summary || typeof summary !== "string") return "Ready to check this page.";
    const trimmed = summary.trim();

    if (/HIGH RISK: Phishing threat detected on unverified domain/i.test(trimmed)) {
      return "High risk. This unverified site looks like a phishing attempt—do not enter passwords or personal details.";
    }
    if (/HIGH RISK: Phishing threat detected/i.test(trimmed)) {
      return "High risk. Avoid entering passwords, payment details, or personal information here.";
    }
    if (/Domain could not be verified via public DNS/i.test(trimmed)) {
      return "This domain could not be verified. Be careful before sharing any information.";
    }
    if (/Exercise caution\. Website exhibits unusual patterns/i.test(trimmed)) {
      return "Be careful. This website shows suspicious signs and may not be genuine.";
    }
    if (/Website appears authentic and safe to visit/i.test(trimmed)) {
      return "Looks safe based on our security checks.";
    }
    if (/Deceptive website blocked:/i.test(trimmed)) {
      return "Blocked as a phishing risk. Do not enter passwords or personal details.";
    }
    return trimmed;
  }

  function applyCheckRow(valElement, descElement, checkObj, defaultLabel, defaultDetail) {
    if (!valElement) return;
    if (!checkObj) {
      valElement.textContent = defaultLabel;
      valElement.className = "check-status status-pass";
      if (descElement) descElement.textContent = defaultDetail || "";
      return;
    }

    valElement.textContent = checkObj.label || defaultLabel;
    const s = checkObj.status || "pass";
    if (s === "pass") {
      valElement.className = "check-status status-pass";
    } else if (s === "warn") {
      valElement.className = "check-status status-warn";
    } else if (s === "fail") {
      valElement.className = "check-status status-fail";
    } else {
      valElement.className = "check-status status-muted";
    }

    const detailText = checkObj.detail || defaultDetail || "";
    if (detailText) {
      valElement.title = detailText;
    }
    if (descElement) {
      descElement.textContent = detailText;
    }
  }
});
