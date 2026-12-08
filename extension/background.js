/**
 * PhishLens - Background Service Worker (Manifest V3)
 * Provides autonomous real-time navigation inspection, asynchronous ML inference,
 * browser-level threat notifications, and per-tab isolation.
 *
 * Strict Privacy: 100% Stateless. Zero browsing history or URLs persisted to disk/DB.
 */

const DEFAULT_BACKEND_URL = "http://127.0.0.1:5000";

// In-memory tab scan states (tabId -> { url, status, risk_score, checks, data, timestamp, isScanning, error })
const tabScanStates = new Map();

// Deduplication cache: key `${tabId}:${normalizedUrl}` -> timestamp
const recentScans = new Map();

// Per-tab temporary bypass map: key `${tabId}:${getNormalizedUrlKey(url)}` -> expiration timestamp
const temporaryBypasses = new Map();

// Per-tab verified safe navigation history: Map<tabId, string[]>
const tabSafeHistory = new Map();

// Per-tab last known non-warning URL: Map<tabId, string>
const tabLastKnownUrl = new Map();

// Per-tab opener tracking (when a suspicious link opens in a new tab from e.g. search results): Map<tabId, number>
const tabOpenerMap = new Map();

// Per-tab flagged threat URLs (ensures Go Back to Safety never returns to a flagged page): Map<tabId, Set<string>>
const tabFlaggedUrls = new Map();

// Per-tab active bypass origin metadata (used to detect cross-domain redirects after Proceed Anyway)
const tabBypassOrigins = new Map();

// Per-tab currently in-flight scan normalized URL (prevents duplicate navigation events from cancelling an in-flight scan of the same URL)
const tabInFlightUrl = new Map();

// Per-tab scan/navigation generations: Map<tabId, number>
// Used to prevent outdated or obsolete scans from applying state or navigating tabs.
const tabScanGenerations = new Map();

/**
 * Increments and returns the next scan generation ID for a tab.
 * Any in-flight scan with an older generation will be discarded upon completion.
 */
function nextScanGeneration(tabId) {
  if (!tabId || tabId < 0) return 0;
  const nextGen = (tabScanGenerations.get(tabId) || 0) + 1;
  tabScanGenerations.set(tabId, nextGen);
  return nextGen;
}

/**
 * Returns the current scan generation ID for a tab.
 */
function getScanGeneration(tabId) {
  if (!tabId || tabId < 0) return 0;
  return tabScanGenerations.get(tabId) || 0;
}

/**
 * Invalidates any in-flight scan for a tab.
 */
function invalidateTabScans(tabId) {
  if (!tabId || tabId < 0) return;
  tabScanGenerations.delete(tabId);
}

/**
 * Returns a browser-neutral internal safety fallback URL (never tied to Google, Bing, or any external site).
 */
function getSafeFallbackUrl() {
  try {
    if (typeof chrome !== "undefined" && chrome.runtime?.getURL) {
      return chrome.runtime.getURL("safe.html");
    }
  } catch (e) {}
  return "about:blank";
}

function getHostnameSafe(rawUrl) {
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch (e) {
    return "";
  }
}

function markUrlFlaggedForTab(tabId, url) {
  if (!tabId || !url) return;
  const set = tabFlaggedUrls.get(tabId) || new Set();
  set.add(getNormalizedUrlKey(url));
  tabFlaggedUrls.set(tabId, set);
  removeUrlFromSafeHistory(tabId, url);
}

function isUrlFlaggedForTab(tabId, url) {
  if (!tabId || !url) return false;
  const set = tabFlaggedUrls.get(tabId);
  return !!(set && set.has(getNormalizedUrlKey(url)));
}

function removeUrlFromSafeHistory(tabId, badUrl) {
  if (!tabId || !badUrl) return;
  const history = tabSafeHistory.get(tabId);
  if (!history || history.length === 0) return;
  const badKey = getNormalizedUrlKey(badUrl);
  const filtered = history.filter((u) => getNormalizedUrlKey(u) !== badKey);
  tabSafeHistory.set(tabId, filtered);
}

/**
 * Checks whether a candidate URL is a valid, safe, non-suspicious web page.
 */
function isValidSafePage(url, suspiciousUrl = null) {
  if (!url || typeof url !== "string") return false;
  const trimmed = url.trim();
  if (trimmed === "" || trimmed === "about:blank" || trimmed.startsWith("about:")) return false;

  // Must be standard web protocol
  if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) return false;

  // Exclude browser internal and extension URLs
  if (trimmed.startsWith("chrome:") || trimmed.startsWith("chrome-extension:") ||
      trimmed.startsWith("edge:") || trimmed.startsWith("view-source:") ||
      trimmed.startsWith("javascript:") || trimmed.startsWith("data:")) {
    return false;
  }

  // Cannot be the current suspicious threat URL
  if (suspiciousUrl) {
    try {
      const uCandidate = new URL(trimmed);
      const uThreat = new URL(suspiciousUrl);
      if (trimmed.toLowerCase() === suspiciousUrl.trim().toLowerCase()) return false;
      if (uCandidate.host.toLowerCase() === uThreat.host.toLowerCase() &&
          uCandidate.pathname.toLowerCase() === uThreat.pathname.toLowerCase()) {
        return false;
      }
    } catch (e) {
      if (trimmed.toLowerCase() === suspiciousUrl.trim().toLowerCase()) return false;
    }
  }

  return true;
}

/**
 * Records a verified safe URL in the tab's navigation history.
 */
function recordSafeNavigation(tabId, url) {
  if (!tabId || !isValidSafePage(url) || isUrlFlaggedForTab(tabId, url)) return;
  const history = tabSafeHistory.get(tabId) || [];
  if (history.length === 0 || history[history.length - 1] !== url) {
    history.push(url);
    if (history.length > 20) history.shift();
    tabSafeHistory.set(tabId, history);
  }
}

/**
 * Retrieves the most recent valid, safe previous page for a tab.
 */
function getValidPreviousSafeUrl(tabId, suspiciousUrl = null) {
  if (!tabId) return null;
  const history = tabSafeHistory.get(tabId) || [];
  for (let i = history.length - 1; i >= 0; i--) {
    const candidate = history[i];
    if (isValidSafePage(candidate, suspiciousUrl) && !isUrlFlaggedForTab(tabId, candidate)) {
      return candidate;
    }
  }
  return null;
}

/**
 * Normalizes URL for deduplication and temporary bypass matching
 */
function getNormalizedUrlKey(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const host = u.host.toLowerCase();
    let pathname = u.pathname || "/";
    if (pathname.length > 1 && pathname.endsWith("/")) {
      pathname = pathname.replace(/\/+$/, "");
    }
    return `${u.protocol}//${host}${pathname}${u.search}`;
  } catch (e) {
    return (rawUrl || "").trim().toLowerCase();
  }
}

/**
 * Checks whether navigation to this exact URL/host has been temporarily authorized for this tab.
 * Never automatically authorizes a DIFFERENT domain after a redirect.
 */
function hasTemporaryBypass(tabId, url) {
  if (!tabId || !url) return false;
  const now = Date.now();
  const key = `${tabId}:${getNormalizedUrlKey(url)}`;
  const expiry = temporaryBypasses.get(key);
  if (expiry && now <= expiry) return true;

  try {
    const u = new URL(url);
    const hostKey = `${tabId}:host:${u.host.toLowerCase()}`;
    const hostExpiry = temporaryBypasses.get(hostKey);
    if (hostExpiry && now <= hostExpiry) return true;
  } catch (e) {}

  return false;
}

/**
 * Checks if a tab with an active Proceed Anyway bypass has redirected to a different domain.
 * If so, clears the old bypass and returns redirect context so the new destination is inspected.
 */
function consumeCrossDomainRedirectFromBypass(tabId, newUrl) {
  if (!tabId || !newUrl) return null;
  const origin = tabBypassOrigins.get(tabId);
  if (!origin) return null;
  if (Date.now() > origin.expiresAt) {
    tabBypassOrigins.delete(tabId);
    return null;
  }

  const newHost = getHostnameSafe(newUrl);
  if (!newHost || !origin.originalHost) return null;
  const normalizedNewHost = newHost.replace(/^www\./, "");
  const normalizedOrigHost = origin.originalHost.replace(/^www\./, "");
  if (normalizedNewHost === normalizedOrigHost) return null;

  // Cross-domain redirect detected after Proceed Anyway!
  // Do NOT trust the redirected destination; revoke the old bypass so the new host is scanned.
  clearBypassesForTab(tabId);
  console.log(`[PhishLens Diagnostic] Cross-domain redirect detected after Proceed Anyway: ${origin.originalHost} -> ${newHost} (Tab ${tabId})`);
  return {
    redirectedFrom: origin.originalUrl,
    redirectedFromHost: origin.originalHost,
    actualDestinationHost: newHost
  };
}

/**
 * Temporarily permits this exact URL (and its exact host) for this specific tab (default 3 minutes).
 * Never extends trust to other domains reached via redirect.
 */
function addTemporaryBypass(tabId, url, durationMs = 180000) {
  if (!tabId || !url) return;
  const expiry = Date.now() + durationMs;
  const key = `${tabId}:${getNormalizedUrlKey(url)}`;
  temporaryBypasses.set(key, expiry);

  try {
    const u = new URL(url);
    const host = u.host.toLowerCase();
    const hostKey = `${tabId}:host:${host}`;
    temporaryBypasses.set(hostKey, expiry);
    tabBypassOrigins.set(tabId, {
      originalUrl: url,
      originalHost: u.hostname.toLowerCase(),
      expiresAt: expiry
    });
  } catch (e) {}
}

/**
 * Clears temporary bypasses for a specific tab
 */
function clearBypassesForTab(tabId) {
  if (!tabId) return;
  const prefix = `${tabId}:`;
  for (const key of temporaryBypasses.keys()) {
    if (key.startsWith(prefix)) {
      temporaryBypasses.delete(key);
    }
  }
  tabBypassOrigins.delete(tabId);
}

// Recent notification tracking
const recentNotifications = new Map();

// In-memory cache of user settings
let cachedSettings = {
  backendUrl: DEFAULT_BACKEND_URL,
  autoScanEnabled: true // ON by default
};

/**
 * Loads and caches user settings from chrome.storage.sync
 */
function syncSettingsFromStorage() {
  chrome.storage?.sync?.get(["backendUrl", "autoScanEnabled"], (res) => {
    if (res) {
      if (res.backendUrl) cachedSettings.backendUrl = res.backendUrl;
      if (res.autoScanEnabled !== undefined) {
        cachedSettings.autoScanEnabled = !!res.autoScanEnabled;
      } else {
        // Initialize default ON
        chrome.storage.sync.set({ autoScanEnabled: true });
        cachedSettings.autoScanEnabled = true;
      }
    }
  });
}

// Initial sync
syncSettingsFromStorage();

// Seed active tab(s) into in-memory safe history when the MV3 service worker wakes up,
// so Go Back to Safety preserves prior browsing context (e.g., search results) even after worker idle.
try {
  if (typeof chrome !== "undefined" && chrome.tabs?.query) {
    chrome.tabs.query({ active: true }, (tabs) => {
      if (chrome.runtime?.lastError || !Array.isArray(tabs)) return;
      tabs.forEach((tab) => {
        if (tab?.id && tab.url && isValidSafePage(tab.url) && !isUrlFlaggedForTab(tab.id, tab.url)) {
          tabLastKnownUrl.set(tab.id, tab.url);
          recordSafeNavigation(tab.id, tab.url);
        }
        if (tab?.id && tab.openerTabId && tab.openerTabId !== tab.id) {
          tabOpenerMap.set(tab.id, tab.openerTabId);
        }
      });
    });
  }
} catch (e) {}

// Storage change listener
chrome.storage?.onChanged?.addListener((changes, area) => {
  if (area === "sync") {
    if (changes.backendUrl !== undefined) {
      cachedSettings.backendUrl = changes.backendUrl.newValue || DEFAULT_BACKEND_URL;
    }
    if (changes.autoScanEnabled !== undefined) {
      cachedSettings.autoScanEnabled = !!changes.autoScanEnabled.newValue;
    }
  }
});

// Installation initialization
chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.sync.get(["backendUrl", "autoScanEnabled"], (res) => {
    const defaults = {};
    if (!res?.backendUrl) defaults.backendUrl = DEFAULT_BACKEND_URL;
    if (res?.autoScanEnabled === undefined) defaults.autoScanEnabled = true; // Default ON
    if (Object.keys(defaults).length > 0) {
      chrome.storage.sync.set(defaults);
    }
  });
});

/**
 * Checks whether a URL is an internal or non-inspectable browser scheme
 */
function isSystemOrInternalUrl(url) {
  if (!url || typeof url !== "string") return true;
  const clean = url.trim().toLowerCase();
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

/**
 * Detects whether an error indicates a tab that has closed, is missing, or is invalid.
 */
function isMissingTabError(error) {
  if (!error) return false;
  const msg = typeof error === "string" ? error : (error.message || String(error));
  return /no tab with id|invalid tab id|tab.*closed|cannot find tab|tabs cannot be edited/i.test(msg);
}

/**
 * Safely updates badge text on a tab without throwing unhandled promise rejections.
 */
function safeSetBadgeText(tabId, text) {
  return new Promise((resolve) => {
    try {
      if (typeof chrome === "undefined" || !chrome.action?.setBadgeText) {
        return resolve();
      }
      const details = { text: text || "" };
      if (typeof tabId === "number" && tabId > 0) {
        details.tabId = tabId;
      }
      const res = chrome.action.setBadgeText(details, () => {
        const err = chrome.runtime?.lastError;
        if (err && !isMissingTabError(err)) {
          console.warn(`[PhishLens] setBadgeText runtime error for tab ${tabId}:`, err.message);
        }
        resolve();
      });
      if (res && typeof res.catch === "function") {
        res.catch((err) => {
          if (!isMissingTabError(err)) {
            console.warn(`[PhishLens] setBadgeText promise error for tab ${tabId}:`, err?.message || err);
          }
          resolve();
        });
      }
    } catch (syncErr) {
      if (!isMissingTabError(syncErr)) {
        console.warn(`[PhishLens] setBadgeText sync error for tab ${tabId}:`, syncErr?.message || syncErr);
      }
      resolve();
    }
  });
}

/**
 * Safely updates badge background color without throwing unhandled promise rejections.
 */
function safeSetBadgeBackgroundColor(tabId, color) {
  return new Promise((resolve) => {
    try {
      if (typeof chrome === "undefined" || !chrome.action?.setBadgeBackgroundColor) {
        return resolve();
      }
      const details = { color: color || "#27845A" };
      if (typeof tabId === "number" && tabId > 0) {
        details.tabId = tabId;
      }
      const res = chrome.action.setBadgeBackgroundColor(details, () => {
        const err = chrome.runtime?.lastError;
        if (err && !isMissingTabError(err)) {
          console.warn(`[PhishLens] setBadgeBackgroundColor runtime error for tab ${tabId}:`, err.message);
        }
        resolve();
      });
      if (res && typeof res.catch === "function") {
        res.catch((err) => {
          if (!isMissingTabError(err)) {
            console.warn(`[PhishLens] setBadgeBackgroundColor promise error for tab ${tabId}:`, err?.message || err);
          }
          resolve();
        });
      }
    } catch (syncErr) {
      if (!isMissingTabError(syncErr)) {
        console.warn(`[PhishLens] setBadgeBackgroundColor sync error for tab ${tabId}:`, syncErr?.message || syncErr);
      }
      resolve();
    }
  });
}

/**
 * Safely updates extension action title (tooltip) without throwing unhandled promise rejections.
 */
function safeSetActionTitle(tabId, title) {
  return new Promise((resolve) => {
    try {
      if (typeof chrome === "undefined" || !chrome.action?.setTitle) {
        return resolve();
      }
      const details = { title: title || "PhishLens Security Protection" };
      if (typeof tabId === "number" && tabId > 0) {
        details.tabId = tabId;
      }
      const res = chrome.action.setTitle(details, () => {
        const err = chrome.runtime?.lastError;
        if (err && !isMissingTabError(err)) {
          console.warn(`[PhishLens] setTitle runtime error for tab ${tabId}:`, err.message);
        }
        resolve();
      });
      if (res && typeof res.catch === "function") {
        res.catch((err) => {
          if (!isMissingTabError(err)) {
            console.warn(`[PhishLens] setTitle promise error for tab ${tabId}:`, err?.message || err);
          }
          resolve();
        });
      }
    } catch (syncErr) {
      if (!isMissingTabError(syncErr)) {
        console.warn(`[PhishLens] setTitle sync error for tab ${tabId}:`, syncErr?.message || syncErr);
      }
      resolve();
    }
  });
}

/**
 * Safely fetches a Tab object. Returns null if tab does not exist or has closed.
 */
function safeGetTab(tabId) {
  if (!tabId || tabId < 0) return Promise.resolve(null);
  return new Promise((resolve) => {
    try {
      if (typeof chrome === "undefined" || !chrome.tabs?.get) {
        return resolve(null);
      }
      const res = chrome.tabs.get(tabId, (tab) => {
        const err = chrome.runtime?.lastError;
        if (err) {
          if (!isMissingTabError(err)) {
            console.warn(`[PhishLens] tabs.get runtime error for tab ${tabId}:`, err.message);
          }
          resolve(null);
        } else {
          resolve(tab || null);
        }
      });
      if (res && typeof res.catch === "function") {
        res.catch((err) => {
          if (!isMissingTabError(err)) {
            console.warn(`[PhishLens] tabs.get promise error for tab ${tabId}:`, err?.message || err);
          }
          resolve(null);
        });
      }
    } catch (syncErr) {
      if (!isMissingTabError(syncErr)) {
        console.warn(`[PhishLens] tabs.get sync error for tab ${tabId}:`, syncErr?.message || syncErr);
      }
      resolve(null);
    }
  });
}

/**
 * Safely updates a tab URL/properties. Returns null if tab does not exist or has closed.
 */
function safeTabsUpdate(tabId, updateProperties, onComplete = null) {
  if (!tabId || tabId < 0) {
    if (onComplete) onComplete(null, new Error("Invalid tab ID"));
    return Promise.resolve(null);
  }

  return new Promise((resolve) => {
    try {
      if (typeof chrome === "undefined" || !chrome.tabs?.update) {
        if (onComplete) onComplete(null, new Error("chrome.tabs.update unavailable"));
        return resolve(null);
      }

      const res = chrome.tabs.update(tabId, updateProperties, (updatedTab) => {
        const err = chrome.runtime?.lastError;
        if (err) {
          if (!isMissingTabError(err)) {
            console.warn(`[PhishLens] tabs.update runtime error for tab ${tabId}:`, err.message);
          }
          if (onComplete) onComplete(null, err);
          resolve(null);
        } else {
          if (onComplete) onComplete(updatedTab, null);
          resolve(updatedTab || null);
        }
      });
      if (res && typeof res.catch === "function") {
        res.catch((err) => {
          if (!isMissingTabError(err)) {
            console.warn(`[PhishLens] tabs.update promise error for tab ${tabId}:`, err?.message || err);
          }
          if (onComplete) onComplete(null, err);
          resolve(null);
        });
      }
    } catch (syncErr) {
      if (!isMissingTabError(syncErr)) {
        console.warn(`[PhishLens] tabs.update sync error for tab ${tabId}:`, syncErr?.message || syncErr);
      }
      if (onComplete) onComplete(null, syncErr);
      resolve(null);
    }
  });
}

/**
 * Safely closes a tab (used only for newly spawned warning tabs after focusing their opener tab).
 */
function safeTabsRemove(tabId) {
  if (!tabId || tabId < 0) return Promise.resolve(false);
  return new Promise((resolve) => {
    try {
      if (typeof chrome === "undefined" || !chrome.tabs?.remove) {
        return resolve(false);
      }
      const res = chrome.tabs.remove(tabId, () => {
        const err = chrome.runtime?.lastError;
        if (err && !isMissingTabError(err)) {
          console.warn(`[PhishLens] tabs.remove runtime error for tab ${tabId}:`, err.message);
        }
        resolve(!err);
      });
      if (res && typeof res.catch === "function") {
        res.catch((err) => {
          if (!isMissingTabError(err)) {
            console.warn(`[PhishLens] tabs.remove promise error for tab ${tabId}:`, err?.message || err);
          }
          resolve(false);
        });
      }
    } catch (syncErr) {
      if (!isMissingTabError(syncErr)) {
        console.warn(`[PhishLens] tabs.remove sync error for tab ${tabId}:`, syncErr?.message || syncErr);
      }
      resolve(false);
    }
  });
}

/**
 * Safely sends a runtime message to a tab's content script.
 * Handles missing tabs and unopened content scripts without throwing unhandled rejections.
 */
function safeTabsSendMessage(tabId, message) {
  if (!tabId || tabId < 0) return Promise.resolve(null);

  return new Promise((resolve) => {
    try {
      if (typeof chrome === "undefined" || !chrome.tabs?.sendMessage) {
        return resolve(null);
      }

      const res = chrome.tabs.sendMessage(tabId, message, (response) => {
        const err = chrome.runtime?.lastError;
        if (err) {
          const isReceivingEnd = /receiving end does not exist|could not establish connection/i.test(err.message || "");
          if (!isMissingTabError(err) && !isReceivingEnd) {
            console.warn(`[PhishLens] tabs.sendMessage runtime error for tab ${tabId}:`, err.message);
          }
          resolve(null);
        } else {
          resolve(response);
        }
      });
      if (res && typeof res.catch === "function") {
        res.catch((err) => {
          const isReceivingEnd = /receiving end does not exist|could not establish connection/i.test(err?.message || "");
          if (!isMissingTabError(err) && !isReceivingEnd) {
            console.warn(`[PhishLens] tabs.sendMessage promise error for tab ${tabId}:`, err?.message || err);
          }
          resolve(null);
        });
      }
    } catch (syncErr) {
      if (!isMissingTabError(syncErr)) {
        console.warn(`[PhishLens] tabs.sendMessage sync error for tab ${tabId}:`, syncErr?.message || syncErr);
      }
      resolve(null);
    }
  });
}

/**
 * Updates extension action badge based on status safely
 */
function updateBadge(tabId, status) {
  if (!tabId || tabId < 0) return;

  if (status === "LEGITIMATE" || status === "SAFE" || status === "BYPASSED") {
    safeSetBadgeText(tabId, "SAFE");
    safeSetBadgeBackgroundColor(tabId, "#27845A"); // Security Green
    safeSetActionTitle(tabId, "PhishLens: Verified Safe");
  } else if (status === "SUSPICIOUS" || status === "WARN") {
    safeSetBadgeText(tabId, "WARN");
    safeSetBadgeBackgroundColor(tabId, "#C58B32"); // Warning Amber
    safeSetActionTitle(tabId, "PhishLens: Suspicious Website Warning");
  } else if (status === "PHISHING" || status === "RISK" || status === "PHISH") {
    safeSetBadgeText(tabId, "RISK");
    safeSetBadgeBackgroundColor(tabId, "#B94343"); // Danger Red
    safeSetActionTitle(tabId, "PhishLens: Phishing Threat Blocked");
  } else if (status === "UNAVAILABLE") {
    safeSetBadgeText(tabId, "OFF");
    safeSetBadgeBackgroundColor(tabId, "#858B87"); // Secondary Grey
    safeSetActionTitle(tabId, "PhishLens: Protection Unavailable");
  } else if (status === "SCANNING") {
    safeSetBadgeText(tabId, "...");
    safeSetBadgeBackgroundColor(tabId, "#203D35"); // Forest Green
    safeSetActionTitle(tabId, "PhishLens: Analyzing Website Security...");
  } else {
    safeSetBadgeText(tabId, "");
    safeSetActionTitle(tabId, "PhishLens Security Protection");
  }
}

/**
 * Dispatches a native browser notification when phishing is detected
 */
function triggerPhishingNotification(targetUrl, result, tabId = null) {
  try {
    let hostname = "Target Website";
    try {
      hostname = new URL(targetUrl).hostname;
    } catch (e) {
      hostname = targetUrl.substring(0, 30);
    }

    const brand = result?.heuristic_detection?.targeted_brand || "";
    const brandText = brand ? ` (Impersonating ${brand.toUpperCase()})` : "";
    const risk = Math.round(result?.risk_score || 90);

    const notificationId = `phishlens-${Date.now()}`;
    chrome.notifications.create(notificationId, {
      type: "basic",
      iconUrl: "icons/icon128.png",
      title: "PhishLens Security Alert: Phishing Blocked",
      message: `Threat identified on ${hostname}${brandText}. Risk Score: ${risk}/100. Do not enter credentials.`,
      priority: 2,
      buttons: [
        { title: "Open Warning Page" },
        { title: "Dismiss Alert" }
      ]
    });

    // Store notification target to handle button click
    recentNotifications.set(notificationId, {
      url: targetUrl,
      status: "PHISHING",
      risk: risk,
      tabId: tabId,
      reasons: result?.reasons || []
    });
  } catch (err) {
    console.warn("[PhishLens] Notification error:", err);
  }
}

/**
 * Dispatches a native browser notification when a suspicious website is detected
 */
function triggerSuspiciousNotification(targetUrl, result, tabId = null) {
  try {
    let hostname = "Target Website";
    try {
      hostname = new URL(targetUrl).hostname;
    } catch (e) {
      hostname = targetUrl.substring(0, 30);
    }

    const risk = Math.round(result?.risk_score || 55);
    const notificationId = `phishlens-suspicious-${Date.now()}`;
    chrome.notifications.create(notificationId, {
      type: "basic",
      iconUrl: "icons/icon128.png",
      title: "PhishLens Warning: Suspicious Website",
      message: `Anomalous structure detected on ${hostname}. Risk Score: ${risk}/100. Exercise caution before proceeding.`,
      priority: 1,
      buttons: [
        { title: "Open Warning Page" },
        { title: "Dismiss Warning" }
      ]
    });

    recentNotifications.set(notificationId, {
      url: targetUrl,
      status: "SUSPICIOUS",
      risk: risk,
      tabId: tabId,
      reasons: result?.reasons || []
    });
  } catch (err) {
    console.warn("[PhishLens] Notification error:", err);
  }
}

/**
 * Performs scan against the local PhishLens ML REST API
 */
async function sendScanRequest(url, webpageFeatures = null) {
  const baseUrl = (cachedSettings.backendUrl || DEFAULT_BACKEND_URL).replace(/\/+$/, "");
  const scanEndpoint = `${baseUrl}/api/scan`;
  console.log("[PhishLens Diagnostic] 2. URL sent for scanning:", url, "| Endpoint:", scanEndpoint);

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 6000); // 6s timeout

  try {
    const response = await fetch(scanEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: url,
        webpage_features: webpageFeatures
      }),
      signal: controller.signal
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      const errData = await response.json().catch(() => ({}));
      throw new Error(errData.error || `Server returned HTTP ${response.status}`);
    }

    return await response.json();
  } catch (err) {
    clearTimeout(timeoutId);
    if (err.name === "AbortError") {
      throw new Error("Backend connection timed out (server unreachable).");
    }
    throw err;
  }
}

/**
 * Core navigation scan orchestrator.
 * Initiates URL-only analysis immediately, independent of whether the domain resolves.
 */
async function processNavigationScan(tabId, rawUrl, source = "auto", webpageFeatures = null, redirectContext = null) {
  if (!tabId || tabId < 0 || !rawUrl || isSystemOrInternalUrl(rawUrl)) {
    return null;
  }

  // Assign per-tab scan generation identifier to sequence async scans
  const scanGeneration = nextScanGeneration(tabId);
  const normalizedTargetKey = getNormalizedUrlKey(rawUrl);

  console.log("[PhishLens Diagnostic] 1. Original URL received:", rawUrl, "| Tab ID:", tabId, "| Gen:", scanGeneration, "| Source:", source);

  // Check if temporarily authorized by user for this specific tab (never applies to cross-domain redirects)
  if (source !== "redirect_committed" && hasTemporaryBypass(tabId, rawUrl)) {
    updateBadge(tabId, "SAFE");
    return {
      url: rawUrl,
      status: "BYPASSED",
      risk_score: 0,
      summary: "User authorized temporary access.",
      reasons: ["Temporary bypass authorized by user."],
      bypassed: true
    };
  }

  // Deduplication check (never skip deduplication for explicit redirect inspections)
  const now = Date.now();
  const dedupKey = `${tabId}:${normalizedTargetKey}`;
  const lastScan = recentScans.get(dedupKey);
  if (source === "auto" && lastScan && (now - lastScan.time) < 4000) {
    // Reuse existing scan state if available
    const existing = tabScanStates.get(tabId);
    if (existing) return existing;
  }

  tabInFlightUrl.set(tabId, normalizedTargetKey);

  // Verify tab still exists before setting initial scanning state
  const tabBefore = await safeGetTab(tabId);
  if (!tabBefore || getScanGeneration(tabId) !== scanGeneration) {
    if (getScanGeneration(tabId) === scanGeneration) {
      tabInFlightUrl.delete(tabId);
    }
    return null;
  }

  // Preserve the tab's prior safe page and opener relationship before overwriting tab state
  if (tabBefore.openerTabId && tabBefore.openerTabId !== tabId && !tabOpenerMap.has(tabId)) {
    tabOpenerMap.set(tabId, tabBefore.openerTabId);
  }
  const existingStateBefore = tabScanStates.get(tabId);
  const priorStateWasThreat = existingStateBefore && (existingStateBefore.status === "PHISHING" || existingStateBefore.status === "SUSPICIOUS");
  if (tabBefore.url && isValidSafePage(tabBefore.url, rawUrl) && !isUrlFlaggedForTab(tabId, tabBefore.url) && !priorStateWasThreat) {
    recordSafeNavigation(tabId, tabBefore.url);
  }

  // Register in-progress state
  recentScans.set(dedupKey, { time: now });
  tabScanStates.set(tabId, {
    url: rawUrl,
    status: "SCANNING",
    isScanning: true,
    generation: scanGeneration,
    timestamp: now,
    redirectedFrom: redirectContext?.redirectedFrom || null,
    redirectedFromHost: redirectContext?.redirectedFromHost || null,
    actualDestinationHost: redirectContext?.actualDestinationHost || getHostnameSafe(rawUrl)
  });
  updateBadge(tabId, "SCANNING");

  try {
    // Perform genuine ML & heuristic detection
    const result = await sendScanRequest(rawUrl, webpageFeatures);

    // CRITICAL POST-SCAN VALIDATION:
    // 1. Verify scan is still the latest generation for this tab (prevents outdated scans overwriting newer ones)
    if (getScanGeneration(tabId) !== scanGeneration) {
      console.log(`[PhishLens] Outdated scan result discarded for tab ${tabId} (${rawUrl}). Current generation ${getScanGeneration(tabId)} != scan generation ${scanGeneration}.`);
      return null;
    }

    // 2. Verify originating tab still exists in the browser (prevents operating on closed tabs)
    const tabAfter = await safeGetTab(tabId);
    if (!tabAfter) {
      console.log(`[PhishLens] Scan completed for tab ${tabId} (${rawUrl}), but tab was closed. Discarding result.`);
      tabScanStates.delete(tabId);
      return null;
    }

    // 2b. If this tab is already displaying PhishLens's warning page, do not overwrite warning state with a superseded scan
    if (source !== "manual" && tabAfter.url && tabAfter.url.includes("warning.html")) {
      return null;
    }

    // 3. Double-check generation after async tab check
    if (getScanGeneration(tabId) !== scanGeneration) {
      return null;
    }

    // Save evaluated state for this tab
    const stateRecord = {
      url: rawUrl,
      status: result.status,
      risk_score: result.risk_score,
      summary: result.summary,
      checks: result.checks,
      reasons: result.reasons,
      data: result,
      isScanning: false,
      generation: scanGeneration,
      timestamp: Date.now(),
      backendOnline: true,
      redirectedFrom: redirectContext?.redirectedFrom || null,
      redirectedFromHost: redirectContext?.redirectedFromHost || null,
      actualDestinationHost: redirectContext?.actualDestinationHost || getHostnameSafe(rawUrl)
    };
    tabScanStates.set(tabId, stateRecord);
    updateBadge(tabId, result.status);

    // Record verified safe page in tab history
    if (result.status === "LEGITIMATE") {
      recordSafeNavigation(tabId, rawUrl);
      tabLastKnownUrl.set(tabId, rawUrl);
    }

    // Handle Threat Verdicts
    if (result.status === "PHISHING" || result.status === "SUSPICIOUS") {
      // Mark this threat URL so Go Back to Safety never navigates back to it
      markUrlFlaggedForTab(tabId, rawUrl);

      const isPhish = result.status === "PHISHING";
      if (isPhish) {
        triggerPhishingNotification(rawUrl, result, tabId);
      } else {
        triggerSuspiciousNotification(rawUrl, result, tabId);
      }

      // Injected banner alert (safeTabsSendMessage handles missing tabs cleanly)
      safeTabsSendMessage(tabId, {
        action: "SHOW_THREAT_BANNER",
        data: result
      });

      // Proactive navigation redirect to internal warning page (passes tabId, exact status, previous safe URL, and redirect origin)
      if (source === "auto" || source === "nav_before" || source === "nav_committed" || source === "redirect_committed" || source === "nav_error" || source === "tab_updated") {
        const prevSafeUrl = getValidPreviousSafeUrl(tabId, rawUrl);
        const prevParam = prevSafeUrl ? `&prev=${encodeURIComponent(prevSafeUrl)}` : "";
        const redirectedFromParam = redirectContext?.redirectedFromHost
          ? `&redirectedFrom=${encodeURIComponent(redirectContext.redirectedFromHost)}`
          : "";
        const warningUrl = chrome.runtime.getURL(
          `warning.html?status=${result.status}&url=${encodeURIComponent(rawUrl)}&risk=${encodeURIComponent(result.risk_score)}&tabId=${tabId}${prevParam}${redirectedFromParam}&reasons=${encodeURIComponent(JSON.stringify(result.reasons || []))}`
        );
        console.log("[PhishLens Diagnostic] 3. URL stored for the warning:", rawUrl, "| Tab ID:", tabId, "| Warning Page:", warningUrl);
        safeTabsUpdate(tabId, { url: warningUrl });
      }
    }

    return stateRecord;
  } catch (err) {
    // If scan was cancelled/superseded or tab closed, do not store error state
    if (getScanGeneration(tabId) !== scanGeneration) {
      return null;
    }
    const tabStillExists = await safeGetTab(tabId);
    if (!tabStillExists || getScanGeneration(tabId) !== scanGeneration) {
      tabScanStates.delete(tabId);
      return null;
    }

    console.warn(`[PhishLens] Scan failure on tab ${tabId} for ${rawUrl}:`, err.message);

    const errorRecord = {
      url: rawUrl,
      status: "UNAVAILABLE",
      error: `Protection Unavailable: ${err.message}`,
      isScanning: false,
      generation: scanGeneration,
      timestamp: Date.now(),
      backendOnline: false
    };
    tabScanStates.set(tabId, errorRecord);
    updateBadge(tabId, "UNAVAILABLE");
    return errorRecord;
  } finally {
    if (getScanGeneration(tabId) === scanGeneration) {
      tabInFlightUrl.delete(tabId);
    }
  }
}

/* ==========================================================================
   TOP-LEVEL MANIFEST V3 EVENT LISTENERS
   ========================================================================== */

/**
 * 0. Tab Creation: Track openerTabId when a link opens in a new tab (e.g. from search results).
 */
chrome.tabs?.onCreated?.addListener((tab) => {
  if (tab?.id && tab?.openerTabId && tab.openerTabId !== tab.id) {
    tabOpenerMap.set(tab.id, tab.openerTabId);
  }
});

/**
 * 1. onBeforeNavigate: Main-frame navigation interceptor.
 * Starts URL ML analysis immediately without waiting for HTML or network response!
 */
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  // Only main frame (frameId === 0)
  if (details.frameId !== 0) return;
  if (!cachedSettings.autoScanEnabled) return;

  if (isSystemOrInternalUrl(details.url)) {
    // If navigating to an actual internal page (and NOT our warning page), clear stale state
    if (!details.url.includes("warning.html")) {
      nextScanGeneration(details.tabId);
      tabInFlightUrl.delete(details.tabId);
      tabScanStates.delete(details.tabId);
      updateBadge(details.tabId, "");
    }
    return;
  }

  // Record prior safe URL before leaving it
  const prevKnown = tabLastKnownUrl.get(details.tabId);
  if (prevKnown && isValidSafePage(prevKnown, details.url) && !isUrlFlaggedForTab(details.tabId, prevKnown)) {
    recordSafeNavigation(details.tabId, prevKnown);
  }

  // Note: hasTemporaryBypass is strictly scoped to the bypassed URL/host,
  // so any navigation to a different domain is automatically scanned without trusting it.
  if (hasTemporaryBypass(details.tabId, details.url)) return;

  processNavigationScan(details.tabId, details.url, "nav_before");
});

/**
 * 2. onCommitted: Handles URL redirects and final committed URLs.
 */
chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  if (!cachedSettings.autoScanEnabled) return;

  // Log server-side HTTP redirects and final committed browser destination
  if (details.transitionQualifiers && details.transitionQualifiers.includes("server_redirect")) {
    console.log(`[PhishLens Diagnostic] 6. Final browser destination (server_redirect committed) on Tab ${details.tabId}:`, details.url, "| Transition:", details.transitionType, "| Qualifiers:", JSON.stringify(details.transitionQualifiers));
  } else if (!isSystemOrInternalUrl(details.url)) {
    console.log(`[PhishLens Diagnostic] 6. Browser destination committed on Tab ${details.tabId}:`, details.url, "| Transition:", details.transitionType);
  }

  if (isSystemOrInternalUrl(details.url)) {
    if (!details.url.includes("warning.html")) {
      nextScanGeneration(details.tabId);
      tabInFlightUrl.delete(details.tabId);
      tabScanStates.delete(details.tabId);
      updateBadge(details.tabId, "");
    }
    return;
  }

  // Always inspect cross-domain navigations/redirects after Proceed Anyway (e.g., paypa1.com -> paypal.com or evil-a -> evil-b).
  // Revoke the old bypass on any host change; only attach "redirectedFrom" notice on real server/client redirects.
  const redirectCtx = consumeCrossDomainRedirectFromBypass(details.tabId, details.url);
  if (redirectCtx) {
    const qualifiers = details.transitionQualifiers || [];
    const isActualRedirect = qualifiers.includes("server_redirect") || qualifiers.includes("client_redirect");
    tabLastKnownUrl.set(details.tabId, details.url);
    processNavigationScan(details.tabId, details.url, "redirect_committed", null, isActualRedirect ? redirectCtx : null);
    return;
  }

  if (hasTemporaryBypass(details.tabId, details.url)) {
    tabLastKnownUrl.set(details.tabId, details.url);
    return;
  }

  const normalizedUrl = getNormalizedUrlKey(details.url);
  if (tabInFlightUrl.get(details.tabId) === normalizedUrl) {
    return;
  }

  const existing = tabScanStates.get(details.tabId);
  // If committed URL changed significantly from initial beforeNavigate (e.g. redirect)
  if (!existing || existing.url !== details.url) {
    processNavigationScan(details.tabId, details.url, "nav_committed");
  }
});

/**
 * 3. onErrorOccurred: Fallback when website fails to resolve or connect (e.g. non-existent domain).
 * Guarantees that URL analysis executes even if DNS or web server fails!
 */
chrome.webNavigation.onErrorOccurred.addListener((details) => {
  if (details.frameId !== 0) return;
  if (!cachedSettings.autoScanEnabled) return;
  if (details.error === "net::ERR_ABORTED") return;
  if (isSystemOrInternalUrl(details.url)) return;
  if (hasTemporaryBypass(details.tabId, details.url)) return;

  const existing = tabScanStates.get(details.tabId);
  if (!existing || existing.status === "SCANNING") {
    processNavigationScan(details.tabId, details.url, "nav_error");
  }
});

/**
 * 4. onHistoryStateUpdated: Single-Page Application (SPA) in-page navigation.
 */
chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId !== 0) return;
  if (!cachedSettings.autoScanEnabled) return;
  if (isSystemOrInternalUrl(details.url)) return;
  if (hasTemporaryBypass(details.tabId, details.url)) return;

  processNavigationScan(details.tabId, details.url, "spa");
});

/**
 * 5. Tab Activation: Restores the existing evaluated badge for the selected tab
 * and records active safe pages into safe navigation history.
 */
chrome.tabs.onActivated.addListener((activeInfo) => {
  const existing = tabScanStates.get(activeInfo.tabId);
  if (existing) {
    updateBadge(activeInfo.tabId, existing.status);
  }
  safeGetTab(activeInfo.tabId).then((tab) => {
    if (!tab) {
      return;
    }
    if (tab.openerTabId && tab.openerTabId !== activeInfo.tabId && !tabOpenerMap.has(activeInfo.tabId)) {
      tabOpenerMap.set(activeInfo.tabId, tab.openerTabId);
    }
    if (!existing) {
      if (tab.url && tab.url.includes("warning.html")) {
        try {
          const u = new URL(tab.url);
          const status = (u.searchParams.get("status") || "PHISHING").toUpperCase();
          updateBadge(activeInfo.tabId, status);
        } catch (e) {
          updateBadge(activeInfo.tabId, "");
        }
      } else {
        updateBadge(activeInfo.tabId, "");
      }
    }
    if (tab.url && isValidSafePage(tab.url) && !isUrlFlaggedForTab(activeInfo.tabId, tab.url)) {
      const state = tabScanStates.get(activeInfo.tabId);
      if (!state || (state.status !== "PHISHING" && state.status !== "SUSPICIOUS")) {
        tabLastKnownUrl.set(activeInfo.tabId, tab.url);
        recordSafeNavigation(activeInfo.tabId, tab.url);
      }
    }
  });
});

/**
 * 6. Tab Removal: Cleans up memory to prevent leaks and invalidates any in-flight scans.
 */
chrome.tabs.onRemoved.addListener((tabId) => {
  invalidateTabScans(tabId);
  tabInFlightUrl.delete(tabId);
  tabScanStates.delete(tabId);
  clearBypassesForTab(tabId);
  tabSafeHistory.delete(tabId);
  tabLastKnownUrl.delete(tabId);
  tabOpenerMap.delete(tabId);
  tabFlaggedUrls.delete(tabId);

  // Clear tab deduplication entries
  const tabPrefix = `${tabId}:`;
  for (const key of recentScans.keys()) {
    if (key.startsWith(tabPrefix)) {
      recentScans.delete(key);
    }
  }

  // Clear pending notifications for this tab
  for (const [notifId, target] of recentNotifications.entries()) {
    if (target?.tabId === tabId) {
      recentNotifications.delete(notifId);
    }
  }
});

/**
 * 7. Tab URL Updates (Omnibox, Address Bar Direct Entry, Redirects, and Restored Tabs)
 */
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (tab?.openerTabId && tab.openerTabId !== tabId && !tabOpenerMap.has(tabId)) {
    tabOpenerMap.set(tabId, tab.openerTabId);
  }
  if (changeInfo.url && cachedSettings.autoScanEnabled) {
    if (isSystemOrInternalUrl(changeInfo.url)) {
      if (!changeInfo.url.includes("warning.html")) {
        nextScanGeneration(tabId);
        tabInFlightUrl.delete(tabId);
        tabScanStates.delete(tabId);
        updateBadge(tabId, "");
      }
      return;
    }

    const prevKnown = tabLastKnownUrl.get(tabId);
    if (prevKnown && isValidSafePage(prevKnown, changeInfo.url) && !isUrlFlaggedForTab(tabId, prevKnown)) {
      recordSafeNavigation(tabId, prevKnown);
    }

    if (hasTemporaryBypass(tabId, changeInfo.url)) {
      tabLastKnownUrl.set(tabId, changeInfo.url);
      return;
    }

    const normalizedUrl = getNormalizedUrlKey(changeInfo.url);
    if (tabInFlightUrl.get(tabId) === normalizedUrl) {
      return;
    }

    const existing = tabScanStates.get(tabId);
    if (!existing || existing.url !== changeInfo.url) {
      processNavigationScan(tabId, changeInfo.url, "tab_updated");
    }
  }
});

/**
 * 8. Browser Notification Button Clicks
 */
chrome.notifications?.onButtonClicked?.addListener((notificationId, buttonIndex) => {
  const target = recentNotifications.get(notificationId);
  if (buttonIndex === 0 && target) {
    const statusParam = target.status || "PHISHING";
    const tabParam = target.tabId ? `&tabId=${target.tabId}` : "";
    const prevSafeUrl = target.tabId ? getValidPreviousSafeUrl(target.tabId, target.url) : null;
    const prevParam = prevSafeUrl ? `&prev=${encodeURIComponent(prevSafeUrl)}` : "";
    const warningUrl = chrome.runtime.getURL(
      `warning.html?status=${statusParam}&url=${encodeURIComponent(target.url)}&risk=${encodeURIComponent(target.risk)}${tabParam}${prevParam}&reasons=${encodeURIComponent(JSON.stringify(target.reasons || []))}`
    );
    chrome.tabs.create({ url: warningUrl });
  }
  chrome.notifications.clear(notificationId);
  recentNotifications.delete(notificationId);
});

chrome.notifications?.onClicked?.addListener((notificationId) => {
  const target = recentNotifications.get(notificationId);
  if (target) {
    const statusParam = target.status || "PHISHING";
    const tabParam = target.tabId ? `&tabId=${target.tabId}` : "";
    const prevSafeUrl = target.tabId ? getValidPreviousSafeUrl(target.tabId, target.url) : null;
    const prevParam = prevSafeUrl ? `&prev=${encodeURIComponent(prevSafeUrl)}` : "";
    const warningUrl = chrome.runtime.getURL(
      `warning.html?status=${statusParam}&url=${encodeURIComponent(target.url)}&risk=${encodeURIComponent(target.risk)}${tabParam}${prevParam}&reasons=${encodeURIComponent(JSON.stringify(target.reasons || []))}`
    );
    chrome.tabs.create({ url: warningUrl });
  }
  chrome.notifications.clear(notificationId);
  recentNotifications.delete(notificationId);
});

/**
 * 9. Runtime Messaging: Communicates with popup, settings, and content scripts.
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Query status for popup display
  if (message.action === "GET_TAB_STATUS") {
    const tabId = message.tabId;
    let tabState = tabScanStates.get(tabId) || null;

    // If current tab is on an actual internal page (and not warning.html), clear stale state
    if (message.currentTabUrl && isSystemOrInternalUrl(message.currentTabUrl) && !message.currentTabUrl.includes("warning.html")) {
      tabScanStates.delete(tabId);
      updateBadge(tabId, "");
      tabState = null;
    } else if ((!tabState || !tabState.url || isSystemOrInternalUrl(tabState.url)) && message.currentTabUrl && message.currentTabUrl.includes("warning.html")) {
      // Reconstruct original threat state from warning.html URL parameters if needed
      try {
        const u = new URL(message.currentTabUrl);
        const originalUrl = u.searchParams.get("url");
        const status = (u.searchParams.get("status") || "PHISHING").toUpperCase();
        const risk = parseFloat(u.searchParams.get("risk") || "100");
        const redirectedFromHost = u.searchParams.get("redirectedFrom") || null;
        let reasons = [];
        try {
          reasons = JSON.parse(u.searchParams.get("reasons") || "[]");
        } catch (e) {}

        tabState = {
          url: originalUrl,
          status: status,
          risk_score: risk,
          summary: `Deceptive website blocked: ${originalUrl}`,
          reasons: reasons,
          redirectedFromHost: redirectedFromHost,
          actualDestinationHost: getHostnameSafe(originalUrl),
          checks: {
            url_structure: { label: "Flagged", status: "fail" },
            domain_similarity: { label: status === "PHISHING" ? "Phishing Threat" : "Suspicious Lookalike", status: "fail" },
            https: { label: originalUrl.startsWith("https") ? "HTTPS Encrypted" : "Unencrypted HTTP", status: originalUrl.startsWith("https") ? "pass" : "warn" },
            entropy: { label: "Analyzed", status: "pass" },
            form_safety: { label: "Blocked", status: "fail" }
          },
          isScanning: false,
          isWarningPage: true,
          timestamp: Date.now()
        };
        tabScanStates.set(tabId, tabState);
        updateBadge(tabId, status);
      } catch (e) {}
    }

    const respondWithSyncedSettings = () => {
      sendResponse({
        tabState: tabState,
        autoScanEnabled: cachedSettings.autoScanEnabled,
        backendUrl: cachedSettings.backendUrl
      });
    };

    if (chrome.storage?.sync?.get) {
      chrome.storage.sync.get(["backendUrl", "autoScanEnabled"], (res) => {
        if (!chrome.runtime?.lastError && res) {
          if (res.backendUrl) cachedSettings.backendUrl = res.backendUrl;
          if (res.autoScanEnabled !== undefined) cachedSettings.autoScanEnabled = !!res.autoScanEnabled;
        }
        respondWithSyncedSettings();
      });
    } else {
      respondWithSyncedSettings();
    }
    return true;
  }

  // Manual Scan button clicked in popup for active tab
  if (message.action === "TRIGGER_MANUAL_SCAN") {
    processNavigationScan(message.tabId, message.url, "manual", message.webpageFeatures)
      .then((state) => sendResponse({ success: true, state: state }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  // Test any custom URL entered in manual test section (Real ML & heuristic pipeline)
  if (message.action === "TEST_CUSTOM_URL") {
    sendScanRequest(message.url, null)
      .then((result) => {
        const stateRecord = {
          url: message.url,
          status: result.status,
          risk_score: result.risk_score,
          summary: result.summary,
          checks: result.checks,
          reasons: result.reasons,
          data: result,
          isScanning: false,
          timestamp: Date.now(),
          backendOnline: true
        };
        sendResponse({ success: true, state: stateRecord });
      })
      .catch((err) => {
        sendResponse({ success: false, error: err.message });
      });
    return true;
  }

  // Content script post-load DOM enrichment
  if (message.action === "ENRICH_TAB_DOM") {
    const tabId = sender?.tab?.id;
    if (tabId && message.url && message.features) {
      // Re-evaluate if page contains password forms or external submission
      const feat = message.features;
      if (feat.num_login_forms > 0 || feat.external_form_action_count > 0 || feat.has_suspicious_redirects) {
        processNavigationScan(tabId, message.url, "enrich", feat);
      }
    }
    sendResponse({ status: "acknowledged" });
    return true;
  }

  // Warning Page Action: Depart to safety
  if (message.action === "GO_TO_SAFETY") {
    const targetTabId = (sender?.tab?.id) || (typeof message.tabId === "number" && message.tabId > 0 ? message.tabId : null);
    const suspiciousUrl = message.suspiciousUrl || (targetTabId ? tabScanStates.get(targetTabId)?.url : null);
    const candidatePrev = message.prevUrl || null;

    const executeSafeNavigation = async (tabIdToNavigate) => {
      if (!tabIdToNavigate) {
        sendResponse({ success: false, error: "Originating tab ID could not be identified." });
        return;
      }
      updateBadge(tabIdToNavigate, "");
      tabScanStates.delete(tabIdToNavigate);
      clearBypassesForTab(tabIdToNavigate);

      // Determine safe destination (completely independent of Google, Bing, or any search engine):
      // 1. If the current tab has a valid previous safe page (e.g. search results or prior site), navigate back to it.
      // 2. Otherwise, if this warning tab was opened as a NEW tab from a still-open safe opener tab
      //    (e.g. clicking a suspicious search result that opened in a new tab), switch focus back to that opener tab
      //    and close ONLY the newly spawned warning tab (never closing the original search-results tab).
      // 3. Otherwise (no valid previous page and no valid opener tab), navigate to PhishLens's internal safe page
      //    (chrome-extension://.../safe.html, or about:blank fallback).
      // 4. Never navigate back to the suspicious URL.
      const trackedPrev = getValidPreviousSafeUrl(tabIdToNavigate, suspiciousUrl);
      const messagePrev = (isValidSafePage(candidatePrev, suspiciousUrl) && !isUrlFlaggedForTab(tabIdToNavigate, candidatePrev))
        ? candidatePrev
        : null;
      const targetPrev = trackedPrev || messagePrev;

      if (targetPrev && isValidSafePage(targetPrev, suspiciousUrl)) {
        console.log("[PhishLens Debug] Go Back to Safety restoring previous page:", targetPrev, "| Tab ID:", tabIdToNavigate);
        sendResponse({ success: true, destination: targetPrev });
        safeTabsUpdate(tabIdToNavigate, { url: targetPrev });
        return;
      }

      // Check whether this tab was opened from another still-open safe tab (e.g. target="_blank" from search results)
      const currentTab = await safeGetTab(tabIdToNavigate);
      const openerId = tabOpenerMap.get(tabIdToNavigate) || currentTab?.openerTabId || null;
      if (openerId && openerId !== tabIdToNavigate) {
        const openerTab = await safeGetTab(openerId);
        if (openerTab && isValidSafePage(openerTab.url, suspiciousUrl) && !isUrlFlaggedForTab(openerId, openerTab.url)) {
          console.log("[PhishLens Debug] Go Back to Safety focusing opener tab:", openerId, openerTab.url, "| Closing warning tab:", tabIdToNavigate);
          await safeTabsUpdate(openerId, { active: true });
          sendResponse({ success: true, switchedToOpener: true, destination: openerTab.url });
          safeTabsRemove(tabIdToNavigate);
          return;
        }
      }

      // Browser-neutral safe fallback (internal PhishLens safety page, never Google/Bing)
      const safeDestination = getSafeFallbackUrl();
      console.log("[PhishLens Debug] Go Back to Safety fallback (no prior page):", safeDestination, "| Tab ID:", tabIdToNavigate);
      sendResponse({ success: true, destination: safeDestination });
      safeTabsUpdate(tabIdToNavigate, { url: safeDestination });
    };

    if (targetTabId) {
      executeSafeNavigation(targetTabId);
    } else {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs && tabs.length > 0) {
          executeSafeNavigation(tabs[0].id);
        } else {
          sendResponse({ success: false, error: "No active tab found for safe navigation." });
        }
      });
    }
    return true;
  }

  // Warning Page Action: Proceed Anyway with temporary tab permission
  if (message.action === "PROCEED_TO_URL") {
    const rawTargetUrl = message.url;
    if (!rawTargetUrl || typeof rawTargetUrl !== "string") {
      sendResponse({ success: false, error: "Target URL is invalid or empty." });
      return true;
    }

    // Protocol and sanity validation
    let validUrl = false;
    try {
      const parsed = new URL(rawTargetUrl);
      if (parsed.protocol === "http:" || parsed.protocol === "https:" || parsed.protocol === "ftp:") {
        validUrl = true;
      }
    } catch (e) {
      validUrl = false;
    }

    if (!validUrl) {
      sendResponse({ success: false, error: "URL protocol or format is invalid and cannot be navigated safely." });
      return true;
    }

    const targetTabId = (sender?.tab?.id) || (typeof message.tabId === "number" && message.tabId > 0 ? message.tabId : null);

    const executeProceed = (tabIdToNavigate) => {
      if (!tabIdToNavigate) {
        sendResponse({ success: false, error: "Originating tab ID could not be identified." });
        return;
      }

      console.log("[PhishLens Diagnostic] 4. URL received by background.js PROCEED_TO_URL handler:", rawTargetUrl, "| Tab ID:", tabIdToNavigate);

      // 1. Temporarily allow this exact URL for this specific tab (3 minutes = 180,000 ms)
      addTemporaryBypass(tabIdToNavigate, rawTargetUrl, 180000);
      if (message.tabId && message.tabId !== tabIdToNavigate) {
        addTemporaryBypass(message.tabId, rawTargetUrl, 180000);
      }

      // 2. Set tab state to temporary safe badge
      updateBadge(tabIdToNavigate, "SAFE");
      tabScanStates.set(tabIdToNavigate, {
        url: rawTargetUrl,
        status: "BYPASSED",
        isScanning: false,
        timestamp: Date.now()
      });

      console.log("[PhishLens Diagnostic] 5. URL passed to tabs.update():", rawTargetUrl, "| Target Tab ID:", tabIdToNavigate);

      // 3. Send response immediately while channel is open before tab navigation unloads context
      sendResponse({ success: true, url: rawTargetUrl });

      // 4. Navigate the correct tab to the EXACT target URL (NEVER substitutes any brand domain)
      safeTabsUpdate(tabIdToNavigate, { url: rawTargetUrl }, (updatedTab, err) => {
        if (err) {
          if (!isMissingTabError(err)) {
            console.warn("[PhishLens Diagnostic] tabs.update proceed notice:", err.message || err);
          }
        } else {
          console.log("[PhishLens Diagnostic] 5b. tabs.update() acknowledged for Tab", tabIdToNavigate, "| Requested:", rawTargetUrl, "| Pending/Current Tab URL:", updatedTab?.pendingUrl || updatedTab?.url);
        }
      });
    };

    if (targetTabId) {
      executeProceed(targetTabId);
    } else {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs && tabs.length > 0) {
          executeProceed(tabs[0].id);
        } else {
          sendResponse({ success: false, error: "No active tab found for proceed navigation." });
        }
      });
    }
    return true;
  }

  // Legacy bypass compatibility
  if (message.action === "BYPASS_THREAT_WARNING") {
    const tabId = message.tabId || sender?.tab?.id;
    if (message.url && tabId) {
      addTemporaryBypass(tabId, message.url, 180000);
    }
    sendResponse({ status: "bypassed" });
    return true;
  }
});
