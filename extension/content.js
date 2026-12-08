/**
 * PhishLens - Content Script
 * Performs safe, read-only DOM characteristic extraction and handles threat warning banners.
 * Strict Privacy: Never captures passwords, typed input values, cookies, or personal data.
 */

(() => {
  // Prevent duplicate execution
  if (window.__PHISHLENS_CONTENT_INJECTED) return;
  window.__PHISHLENS_CONTENT_INJECTED = true;

  /**
   * Safely reads an HTML attribute string without triggering DOM named-property shadowing
   * (e.g., when a <form> contains <input name="id">, <input name="action">, or <input name="name">).
   */
  function getSafeAttribute(element, attrName) {
    try {
      let value = null;
      if (typeof Element !== "undefined" && element instanceof Element && typeof Element.prototype.getAttribute === "function") {
        value = Element.prototype.getAttribute.call(element, attrName);
      } else if (element && typeof element.getAttribute === "function") {
        value = element.getAttribute(attrName);
      }
      return typeof value === "string" ? value : "";
    } catch (e) {
      return "";
    }
  }

  /**
   * Safely inspects DOM elements for structural security characteristics.
   */
  function extractSafePageFeatures() {
    try {
      const currentHost = (window.location.hostname || "").toLowerCase();
      const baseUri = document.baseURI || window.location.href;
      
      // Form and input field metrics
      const forms = Array.from(document.querySelectorAll("form"));
      const passwordInputs = Array.from(document.querySelectorAll('input[type="password"]'));
      const hiddenInputs = Array.from(document.querySelectorAll('input[type="hidden"]'));
      
      // Count login forms (forms with password inputs or login-related keywords in attributes)
      let loginFormsCount = 0;
      let externalActionFormsCount = 0;

      forms.forEach((form) => {
        try {
          if (!form) return;

          const hasPassword = typeof form.querySelector === "function"
            ? form.querySelector('input[type="password"]') !== null
            : false;

          const rawId = getSafeAttribute(form, "id");
          const rawAction = getSafeAttribute(form, "action").trim();
          const rawName = getSafeAttribute(form, "name");

          const formId = rawId.toLowerCase();
          const formAction = rawAction.toLowerCase();
          const formName = rawName.toLowerCase();

          const isLoginHeuristic = (
            hasPassword ||
            formId.includes("login") || formId.includes("signin") || formId.includes("auth") ||
            formAction.includes("login") || formAction.includes("signin") ||
            formName.includes("login") || formName.includes("signin")
          );

          if (isLoginHeuristic) {
            loginFormsCount++;
          }

          // Resolve relative and absolute form action URLs against document.baseURI
          if (rawAction) {
            try {
              const actionUrl = new URL(rawAction, baseUri);
              if (actionUrl.protocol === "http:" || actionUrl.protocol === "https:") {
                const actionHost = (actionUrl.hostname || "").toLowerCase();
                if (actionHost && currentHost && actionHost !== currentHost && !actionHost.endsWith("." + currentHost)) {
                  externalActionFormsCount++;
                }
              }
            } catch (e) {
              // Malformed action URL - ignore safely
            }
          }
        } catch (formErr) {
          // Isolate malformed form errors so extraction continues for remaining forms
          console.warn("[PhishLens] Skipping malformed form during feature extraction:", formErr);
        }
      });

      // Count external links
      const links = Array.from(document.querySelectorAll("a[href]"));
      let externalLinksCount = 0;
      links.forEach((a) => {
        try {
          const rawHref = getSafeAttribute(a, "href").trim();
          if (!rawHref) return;
          const linkUrl = new URL(rawHref, baseUri);
          if (linkUrl.protocol === "http:" || linkUrl.protocol === "https:") {
            const linkHost = (linkUrl.hostname || "").toLowerCase();
            if (linkHost && currentHost && linkHost !== currentHost && !linkHost.endsWith("." + currentHost)) {
              externalLinksCount++;
            }
          }
        } catch (e) {
          // Ignore invalid hrefs
        }
      });

      // Check client-side redirect metrics via performance API
      let hasSuspiciousRedirects = false;
      try {
        const navEntries = performance.getEntriesByType("navigation");
        if (navEntries && navEntries.length > 0) {
          const nav = navEntries[0];
          if (nav.redirectCount && nav.redirectCount > 1) {
            hasSuspiciousRedirects = true;
          }
        }
      } catch (e) {
        hasSuspiciousRedirects = false;
      }

      return {
        num_login_forms: loginFormsCount,
        num_password_inputs: passwordInputs.length,
        num_external_links: externalLinksCount,
        num_hidden_inputs: hiddenInputs.length,
        page_title: document.title || "",
        external_form_action_count: externalActionFormsCount,
        has_suspicious_redirects: hasSuspiciousRedirects
      };
    } catch (err) {
      console.warn("[PhishLens] Error extracting page features:", err);
      return {
        num_login_forms: 0,
        num_password_inputs: 0,
        num_external_links: 0,
        num_hidden_inputs: 0,
        page_title: document.title || "",
        external_form_action_count: 0,
        has_suspicious_redirects: false
      };
    }
  }

  /**
   * Injects a floating cybersecurity alert banner if phishing is detected.
   * Styled according to the PhishLens professional security palette.
   */
  function showThreatWarningBanner(data) {
    if (document.getElementById("phishlens-warning-banner")) return;

    const isSuspicious = data?.status === "SUSPICIOUS";
    const bgMain = isSuspicious ? "#C58B32" : "#B94343";
    const bgBorder = isSuspicious ? "#A06E22" : "#8B2C2C";
    const riskScore = Math.round(data?.risk_score || (isSuspicious ? 55 : 90));
    const brandTarget = data?.heuristic_detection?.targeted_brand || "";
    const brandNotice = brandTarget ? ` (Impersonating ${brandTarget.toUpperCase()})` : "";
    const alertTitle = isSuspicious
      ? "PhishLens Security Warning: Suspicious Website Detected"
      : `PhishLens Security Alert: Phishing Website Detected${brandNotice}`;
    const alertSub = isSuspicious
      ? `Risk Score: ${riskScore}/100. Anomalous patterns detected. Exercise caution before entering credentials.`
      : `Risk Score: ${riskScore}/100. Do not enter credentials, passwords, or personal financial details.`;

    const banner = document.createElement("div");
    banner.id = "phishlens-warning-banner";
    banner.style.cssText = `
      position: fixed !important;
      top: 0 !important;
      left: 0 !important;
      width: 100% !important;
      background: ${bgMain} !important;
      color: #FFFFFF !important;
      padding: 12px 20px !important;
      box-shadow: 0 4px 14px rgba(37, 43, 41, 0.25) !important;
      z-index: 2147483647 !important;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif !important;
      display: flex !important;
      align-items: center !important;
      justify-content: space-between !important;
      border-bottom: 2px solid ${bgBorder} !important;
      box-sizing: border-box !important;
    `;

    banner.innerHTML = `
      <div style="display: flex; align-items: center; gap: 12px;">
        <span style="font-size: 20px; line-height: 1;">⚠️</span>
        <div>
          <strong style="font-size: 13px; letter-spacing: 0.2px;">${alertTitle}</strong>
          <div style="font-size: 11px; opacity: 0.95; margin-top: 1px;">
            ${alertSub}
          </div>
        </div>
      </div>
      <div style="display: flex; gap: 8px; align-items: center;">
        <button id="phishlens-details-btn" style="
          background: #FFFFFF; color: ${bgMain}; border: 1px solid #FFFFFF; border-radius: 4px;
          padding: 6px 12px; font-size: 11px; font-weight: 700; cursor: pointer;">
          View Security Report
        </button>
        <button id="phishlens-leave-btn" style="
          background: ${bgBorder}; color: #FFFFFF; border: 1px solid ${bgBorder}; border-radius: 4px;
          padding: 6px 12px; font-size: 11px; font-weight: 600; cursor: pointer;">
          Leave Website
        </button>
        <button id="phishlens-dismiss-btn" style="
          background: transparent; color: #F5F4EF; border: 1px solid rgba(255,255,255,0.4); border-radius: 4px;
          padding: 6px 10px; font-size: 11px; cursor: pointer;">
          Dismiss
        </button>
      </div>
    `;

    document.body.prepend(banner);

    document.getElementById("phishlens-details-btn")?.addEventListener("click", () => {
      const statusParam = isSuspicious ? "SUSPICIOUS" : "PHISHING";
      const warningUrl = chrome.runtime.getURL(
        `warning.html?status=${statusParam}&url=${encodeURIComponent(window.location.href)}&risk=${encodeURIComponent(riskScore)}&reasons=${encodeURIComponent(JSON.stringify(data?.reasons || []))}`
      );
      window.location.href = warningUrl;
    });

    document.getElementById("phishlens-leave-btn")?.addEventListener("click", () => {
      const safeFallback = (typeof chrome !== "undefined" && chrome.runtime?.getURL)
        ? chrome.runtime.getURL("safe.html")
        : "about:blank";
      if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage) {
        chrome.runtime.sendMessage({ action: "GO_TO_SAFETY", suspiciousUrl: window.location.href }, (resp) => {
          if (resp?.switchedToOpener) {
            return;
          }
          const dest = resp?.destination || safeFallback;
          window.location.href = dest;
        });
      } else {
        window.location.href = safeFallback;
      }
    });

    document.getElementById("phishlens-dismiss-btn")?.addEventListener("click", () => {
      banner.remove();
    });
  }

  // Listen for messages from background script or popup
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === "EXTRACT_PAGE_FEATURES") {
      const features = extractSafePageFeatures();
      sendResponse({ status: "success", features: features });
      return true;
    }

    if (message.action === "SHOW_THREAT_BANNER") {
      showThreatWarningBanner(message.data);
      sendResponse({ status: "banner_displayed" });
      return true;
    }
  });

  // Post-load DOM characteristic enrichment
  window.addEventListener("load", () => {
    setTimeout(() => {
      const features = extractSafePageFeatures();
      chrome.runtime?.sendMessage?.({
        action: "ENRICH_TAB_DOM",
        url: window.location.href,
        features: features
      });
    }, 500);
  });
})();
