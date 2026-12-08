/**
 * PhishLens - Warning Page Controller
 * Displays verified threat intelligence and coordinates safe tab navigation
 * through the background service worker.
 */

document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const targetUrl = params.get("url") || "";
  const riskScore = params.get("risk") || "--";
  const statusParam = (params.get("status") || "PHISHING").toUpperCase();
  const rawTabId = params.get("tabId");
  const targetTabId = rawTabId ? parseInt(rawTabId, 10) : null;
  const reasonsRaw = params.get("reasons");
  const prevUrlParam = params.get("prev") || "";
  const redirectedFromParam = params.get("redirectedFrom") || "";

  console.log("[PhishLens Diagnostic] 3b. URL retrieved by warning.js:", targetUrl, "| Tab ID:", targetTabId, "| Status:", statusParam);

  const blockedUrlEl = document.getElementById("blocked-url");
  const destinationDomainWrapEl = document.getElementById("destination-domain");
  const destinationDomainValEl = document.getElementById("destination-domain-value");
  const redirectNoticeEl = document.getElementById("redirect-notice");
  const riskBadgeEl = document.getElementById("risk-badge");
  const reasonsListEl = document.getElementById("reasons-list");
  const btnSafe = document.getElementById("btn-safe");
  const btnProceed = document.getElementById("btn-proceed");
  const warningTitleEl = document.getElementById("warning-title");
  const warningSubtitleEl = document.getElementById("warning-subtitle");
  const warningLeadEl = document.getElementById("warning-lead");
  const guidanceBoxEl = document.getElementById("guidance-box");
  const warningErrorBox = document.getElementById("warning-error-box");

  function showError(msg) {
    if (warningErrorBox) {
      warningErrorBox.textContent = msg;
      warningErrorBox.classList.remove("hidden");
    }
  }

  function clearError() {
    if (warningErrorBox) {
      warningErrorBox.textContent = "";
      warningErrorBox.classList.add("hidden");
    }
  }

  // Display blocked URL safely via textContent
  if (blockedUrlEl) {
    blockedUrlEl.textContent = targetUrl || "Unknown Target URL";
  }

  // Extract and clearly display the actual destination domain (important for lookalikes, redirects, and @ deception)
  let actualDestinationHost = "";
  try {
    if (targetUrl) {
      actualDestinationHost = new URL(targetUrl).hostname;
    }
  } catch (e) {
    actualDestinationHost = "";
  }

  if (destinationDomainValEl) {
    if (actualDestinationHost) {
      destinationDomainValEl.textContent = actualDestinationHost;
    } else if (destinationDomainWrapEl) {
      destinationDomainWrapEl.style.display = "none";
    }
  }

  // Display redirect notice when this warning was triggered after following a cross-domain redirect
  if (redirectNoticeEl && redirectedFromParam) {
    const destDisplay = actualDestinationHost || targetUrl;
    redirectNoticeEl.textContent = `You were redirected from ${redirectedFromParam} to ${destDisplay}. PhishLens inspected this new destination separately.`;
    redirectNoticeEl.classList.remove("hidden");
  }

  // Set risk badge
  if (riskBadgeEl) {
    riskBadgeEl.textContent = `${statusParam}: ${riskScore}/100`;
  }

  // Apply theme and messages based on severity
  if (statusParam === "SUSPICIOUS") {
    document.body.classList.add("status-suspicious");
    if (warningTitleEl) warningTitleEl.textContent = "Suspicious Website Warning";
    if (warningSubtitleEl) warningSubtitleEl.textContent = "PhishLens detected unusual signs on this website";
    if (warningLeadEl) {
      warningLeadEl.textContent = "This website's name or structure looks suspicious and may not be safe. Please be careful before proceeding.";
    }
    if (guidanceBoxEl) {
      guidanceBoxEl.innerHTML = "<strong>What you should do:</strong> Make sure this website is genuine before entering any passwords, account information, or personal details.";
    }
  }

  // Safe JSON reasons parsing (prevents double URI decoding crash)
  let reasons = [];
  if (reasonsRaw) {
    try {
      const parsed = JSON.parse(reasonsRaw);
      if (Array.isArray(parsed)) {
        reasons = parsed.filter(item => typeof item === "string");
      } else {
        reasons = [String(parsed)];
      }
    } catch (error) {
      reasons = [reasonsRaw];
    }
  }

  if (reasonsListEl) {
    const hasSpecificThreat = Array.isArray(reasons) && reasons.some(
      (r) => typeof r === "string" && !r.startsWith("Machine Learning URL Analysis:") && !r.startsWith("Verified official ")
    );
    const cleanedReasons = [];
    const seen = new Set();

    if (Array.isArray(reasons)) {
      reasons.forEach((r) => {
        if (!r || typeof r !== "string") return;
        const trimmed = r.trim();
        if (hasSpecificThreat && trimmed.startsWith("Machine Learning URL Analysis:") && /low phishing probability|low statistical anomaly|baseline lexical structure/i.test(trimmed)) {
          return;
        }
        const line = simplifySecurityExplanation(trimmed);
        if (line && !seen.has(line)) {
          seen.add(line);
          cleanedReasons.push(line);
        }
      });
    }

    if (cleanedReasons.length > 0) {
      reasonsListEl.innerHTML = "";
      cleanedReasons.slice(0, 4).forEach((line) => {
        const li = document.createElement("li");
        li.textContent = line;
        reasonsListEl.appendChild(li);
      });
    } else {
      reasonsListEl.innerHTML = "<li>This web address triggered phishing warning signs. Avoid entering passwords or personal information here.</li>";
    }
  }

  /**
   * Rewrites technical security explanations into simple, natural, human-friendly English.
   */
  function simplifySecurityExplanation(raw) {
    if (!raw || typeof raw !== "string") return "";
    const trimmed = raw.trim();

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

    // Deceptive URL userinfo (@ symbol deception)
    if (trimmed.startsWith("Deceptive URL Userinfo:") || trimmed.startsWith("Suspicious URL Userinfo:")) {
      const hostMatch = trimmed.match(/destination host \('([^']+)'\)/i);
      const prefixMatch = trimmed.match(/prefix credentials \('([^']+)'\)/i);
      if (hostMatch && prefixMatch) {
        return `This link uses an '@' symbol to hide its real destination ('${hostMatch[1]}') behind '${prefixMatch[1]}'. Opening it takes you to '${hostMatch[1]}'.`;
      }
      return "This link uses an '@' symbol to disguise where it actually leads. Do not enter login details here.";
    }

    // Typosquatting / Lookalike spelling
    if (trimmed.startsWith("Possible typosquatting:")) {
      const cleanDetails = trimmed.replace(/^Possible typosquatting:\s*/i, "");
      const lowerStart = cleanDetails ? cleanDetails.charAt(0).toLowerCase() + cleanDetails.slice(1) : "the domain closely resembles a well-known brand.";
      return `This domain looks like a lookalike address—${lowerStart}`;
    }

    // Brand impersonation
    if (trimmed.startsWith("Brand Token Imitation:") || trimmed.startsWith("Brand Token in Subdomain:") || trimmed.startsWith("Brand Impersonation in Path:")) {
      const brandMatch = trimmed.match(/protected brand '([^']+)'/i) || trimmed.match(/targets '([^']+)'/i);
      const brandName = brandMatch ? brandMatch[1] : "a well-known service";
      return `This address uses ${brandName}'s name on an unrelated domain, which is a common sign of impersonation.`;
    }

    // Punycode homograph attack
    if (trimmed.startsWith("Punycode homograph attack")) {
      return "This domain uses lookalike non-Latin characters to mimic a familiar website name.";
    }

    // Domain verification / DNS warning
    if (trimmed.startsWith("Domain Verification Warning:") || trimmed.startsWith("Domain Verification:") || trimmed.startsWith("Heuristic Rule - Domain Verification:")) {
      return "We could not find an active public DNS record for this domain, so we cannot verify that it is genuine.";
    }

    // Raw IP address host
    if (trimmed.startsWith("Heuristic Rule - Raw IP Hostname:") || trimmed.startsWith("Host uses raw numeric IP")) {
      return "This link goes directly to a numeric IP address instead of a registered domain name.";
    }

    // Suspicious domain / subdomain / syntax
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

    // Query/redirect & path rules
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

    // Webpage DOM findings
    if (/external third-party domain/i.test(trimmed)) {
      return "A password form on this page sends your login details to a different website.";
    }
    if (trimmed.startsWith("Identity Mismatch:")) {
      return "The page title claims to be a different company than the website's actual domain.";
    }

    // Machine Learning URL Analysis
    if (trimmed.startsWith("Machine Learning URL Analysis:")) {
      const pctMatch = trimmed.match(/\((\d+(?:\.\d+)?)%/);
      const pctStr = pctMatch ? ` (${pctMatch[1]}% risk)` : "";
      if (/high statistical resemblance/i.test(trimmed)) {
        return `Our URL model flagged strong phishing patterns in this web address${pctStr}.`;
      }
      if (/moderate anomaly/i.test(trimmed)) {
        return `Our URL model noticed unusual patterns in this web address${pctStr}.`;
      }
      return "The web address itself looked normal, but other security checks raised warnings.";
    }

    // Unencrypted connection
    if (trimmed.startsWith("Unencrypted Connection:") || trimmed.startsWith("Heuristic Rule - Unencrypted Connection:")) {
      return "Your connection is not encrypted (HTTP), so anything you type could be intercepted.";
    }

    // Verified official domains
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
   * Returns a browser-neutral internal safety fallback URL (never tied to Google, Bing, or any search engine).
   */
  function getSafeFallbackUrl() {
    try {
      if (typeof chrome !== "undefined" && chrome.runtime?.getURL) {
        return chrome.runtime.getURL("safe.html");
      }
    } catch (e) {}
    return "about:blank";
  }

  /**
   * Helper to validate a safe return destination (accepts prior safe HTTP/HTTPS pages
   * as well as PhishLens's internal safe.html or about:blank fallback).
   */
  function isValidSafeDestination(url, currentThreatUrl) {
    if (!url || typeof url !== "string") return false;
    const trimmed = url.trim();
    if (trimmed === "") return false;

    // Allow our own internal safe fallback page or about:blank
    const internalSafe = getSafeFallbackUrl();
    if (trimmed === "about:blank" || (internalSafe && trimmed === internalSafe)) {
      return true;
    }

    if (trimmed.startsWith("about:")) return false;
    if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) return false;
    if (trimmed.startsWith("chrome:") || trimmed.startsWith("chrome-extension:") ||
        trimmed.startsWith("edge:") || trimmed.startsWith("view-source:") ||
        trimmed.startsWith("javascript:") || trimmed.startsWith("data:")) return false;
    if (currentThreatUrl && trimmed.toLowerCase() === currentThreatUrl.trim().toLowerCase()) return false;
    return true;
  }

  /**
   * "GO BACK TO SAFETY"
   * Returns to the user's previous browsing page (or focuses the opener tab if opened in a new tab),
   * or falls back to PhishLens's internal safe page if no valid previous page exists.
   * Completely independent of Google, Bing, or any external search engine.
   * Never navigates to the suspicious URL.
   */
  btnSafe?.addEventListener("click", () => {
    clearError();
    btnSafe.disabled = true;
    if (btnProceed) btnProceed.disabled = true;

    btnSafe.innerHTML = `
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="spin">
        <circle cx="12" cy="12" r="10" stroke-opacity="0.25"></circle>
        <path d="M12 2a10 10 0 0 1 10 10"></path>
      </svg>
      Departing to safety...
    `;

    const fallbackUrl = getSafeFallbackUrl();

    const executeDeparture = (dest) => {
      const finalDest = isValidSafeDestination(dest, targetUrl) ? dest : fallbackUrl;
      window.location.replace(finalDest);
    };

    if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage) {
      chrome.runtime.sendMessage(
        {
          action: "GO_TO_SAFETY",
          tabId: targetTabId,
          suspiciousUrl: targetUrl,
          prevUrl: prevUrlParam
        },
        (response) => {
          // If the background worker switched focus back to an existing opener tab and closed this warning tab,
          // do not overwrite window.location.
          if (response && response.switchedToOpener) {
            return;
          }
          if (response && response.destination) {
            executeDeparture(response.destination);
          } else {
            const dest = isValidSafeDestination(prevUrlParam, targetUrl) ? prevUrlParam : fallbackUrl;
            executeDeparture(dest);
          }
        }
      );
    } else {
      const dest = isValidSafeDestination(prevUrlParam, targetUrl) ? prevUrlParam : fallbackUrl;
      executeDeparture(dest);
    }
  });

  /**
   * "PROCEED ANYWAY"
   * Requests explicit confirmation, verifies URL format, and instructs the background
   * service worker to temporarily whitelist the exact URL for this tab and execute navigation.
   */
  btnProceed?.addEventListener("click", () => {
    clearError();

    // 1. Sanity check URL
    if (!targetUrl || (!targetUrl.startsWith("http://") && !targetUrl.startsWith("https://") && !targetUrl.startsWith("ftp://"))) {
      showError("Navigation blocked: Destination URL is missing or has an unsupported protocol.");
      return;
    }

    // 2. Explicit confirmation modal showing the exact destination domain
    const domainNote = actualDestinationHost
      ? `\n\nActual destination domain: ${actualDestinationHost}\nExact URL: ${targetUrl}\n\nNote: If this site redirects you to another domain, PhishLens will inspect the new destination separately.`
      : "";
    const warningPrompt = statusParam === "PHISHING"
      ? `CRITICAL WARNING: PhishLens identified this website as a high-risk phishing threat designed to steal passwords, financial credentials, or personal information.${domainNote}\n\nProceeding is strongly discouraged and may compromise your security.\n\nDo you still wish to proceed anyway?`
      : `CAUTION: This website exhibits suspicious characteristics and structural anomalies.${domainNote}\n\nAre you sure you want to proceed anyway?`;

    const confirmed = window.confirm(warningPrompt);
    if (!confirmed) {
      return;
    }

    // 3. UI feedback
    btnSafe.disabled = true;
    btnProceed.disabled = true;
    const originalProceedHTML = btnProceed.innerHTML;
    btnProceed.textContent = "Proceeding to website...";

    console.log("[PhishLens Diagnostic] 4. URL received by Proceed Anyway click handler:", targetUrl, "| Tab ID:", targetTabId);

    // 4. Delegate navigation & temporary bypass to background service worker
    if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage) {
      chrome.runtime.sendMessage(
        {
          action: "PROCEED_TO_URL",
          url: targetUrl,
          tabId: targetTabId
        },
        (response) => {
          // If the message port closed because the background worker already initiated navigation,
          // this is an expected byproduct of navigation unloading the page. Ensure fallback:
          if (chrome.runtime.lastError) {
            const lastErrMsg = chrome.runtime.lastError.message || "";
            if (lastErrMsg.includes("message port closed") || lastErrMsg.includes("receiving end does not exist")) {
              window.location.replace(targetUrl);
              return;
            }
            showError(`Navigation error: ${lastErrMsg}`);
            btnSafe.disabled = false;
            btnProceed.disabled = false;
            btnProceed.innerHTML = originalProceedHTML;
            return;
          }

          if (response && response.success) {
            // Background successfully registered bypass and executed chrome.tabs.update()
            console.log("[PhishLens Diagnostic] Proceed confirmed by background for URL:", response.url);
          } else {
            const err = response?.error || "Failed to proceed to URL.";
            showError(`Navigation error: ${err}`);
            btnSafe.disabled = false;
            btnProceed.disabled = false;
            btnProceed.innerHTML = originalProceedHTML;
          }
        }
      );
    } else {
      // Direct window fallback
      window.location.replace(targetUrl);
    }
  });
});
