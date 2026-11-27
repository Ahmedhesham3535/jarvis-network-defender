"""Offline domain intelligence: who owns a domain and what it is used for.

This is a small, curated list - Jarvis's "experience" of what normal traffic
looks like on a typical Windows laptop. Matching is by domain suffix, so
"edgedl.me.gvt1.com" matches the "gvt1.com" entry.

Unknown domains are NOT bad - they are just "not in my notes yet", which is
exactly when an analyst should take a look.

Fields: owner, purpose, category, safe_over_http
  safe_over_http = True for services that use plain HTTP *by design* and protect
  their content with digital signatures (OCSP, CRLs, signed updates, connectivity
  checks). Jarvis won't raise the "unencrypted HTTP" warning for those.
"""

from typing import Dict, Optional

KNOWN_DOMAINS: Dict[str, Dict] = {
    # --- Microsoft / Windows
    "msftncsi.com": {"owner": "Microsoft", "purpose": "Windows network connectivity check ('am I online?')",
                     "category": "OS service", "safe_over_http": True},
    "msftconnecttest.com": {"owner": "Microsoft", "purpose": "Windows network connectivity check",
                            "category": "OS service", "safe_over_http": True},
    "windowsupdate.com": {"owner": "Microsoft", "purpose": "Windows Update downloads (signed)",
                          "category": "Updates", "safe_over_http": True},
    "update.microsoft.com": {"owner": "Microsoft", "purpose": "Windows Update", "category": "Updates"},
    "delivery.mp.microsoft.com": {"owner": "Microsoft", "purpose": "Windows/Store update delivery",
                                  "category": "Updates", "safe_over_http": True},
    "microsoft.com": {"owner": "Microsoft", "purpose": "Microsoft services", "category": "Vendor"},
    "live.com": {"owner": "Microsoft", "purpose": "Microsoft account / Outlook", "category": "Account / email"},
    "office.com": {"owner": "Microsoft", "purpose": "Microsoft 365 / Office", "category": "Productivity"},
    "office.net": {"owner": "Microsoft", "purpose": "Microsoft 365 / Office", "category": "Productivity"},
    "microsoftonline.com": {"owner": "Microsoft", "purpose": "Microsoft sign-in", "category": "Account"},
    "msn.com": {"owner": "Microsoft", "purpose": "MSN news / Windows widgets", "category": "News"},
    "bing.com": {"owner": "Microsoft", "purpose": "Bing search / Windows search", "category": "Search"},
    "events.data.microsoft.com": {"owner": "Microsoft", "purpose": "Windows telemetry (diagnostic data)",
                                  "category": "Telemetry"},
    "skype.com": {"owner": "Microsoft", "purpose": "Skype / Teams calling", "category": "Communication"},
    "teams.microsoft.com": {"owner": "Microsoft", "purpose": "Microsoft Teams", "category": "Communication"},
    "azureedge.net": {"owner": "Microsoft", "purpose": "Azure content delivery network", "category": "CDN"},
    "trafficmanager.net": {"owner": "Microsoft", "purpose": "Azure traffic routing (CNAME targets)",
                           "category": "Cloud infrastructure"},
    "azure.com": {"owner": "Microsoft", "purpose": "Azure cloud services", "category": "Cloud"},
    "windows.net": {"owner": "Microsoft", "purpose": "Azure storage / cloud services", "category": "Cloud"},
    "visualstudio.com": {"owner": "Microsoft", "purpose": "VS Code / Visual Studio services",
                         "category": "Developer tools"},
    "vscode-cdn.net": {"owner": "Microsoft", "purpose": "VS Code downloads and extensions",
                       "category": "Developer tools"},
    "github.com": {"owner": "GitHub (Microsoft)", "purpose": "Code hosting", "category": "Developer tools"},
    "githubusercontent.com": {"owner": "GitHub (Microsoft)", "purpose": "GitHub file and avatar content",
                              "category": "Developer tools"},
    "linkedin.com": {"owner": "LinkedIn (Microsoft)", "purpose": "Professional network", "category": "Social"},
    # --- Google
    "google.com": {"owner": "Google", "purpose": "Google search and services", "category": "Search"},
    "googleapis.com": {"owner": "Google", "purpose": "Google APIs, incl. Chrome updates and sync",
                       "category": "Vendor API"},
    "gstatic.com": {"owner": "Google", "purpose": "Google static content (images, scripts)", "category": "CDN"},
    "gvt1.com": {"owner": "Google", "purpose": "Google downloads - Chrome and component updates (signed)",
                 "category": "Updates", "safe_over_http": True},
    "gvt2.com": {"owner": "Google", "purpose": "Google downloads / connectivity", "category": "Updates",
                 "safe_over_http": True},
    "googleusercontent.com": {"owner": "Google", "purpose": "User content hosted by Google", "category": "CDN"},
    "googlevideo.com": {"owner": "Google", "purpose": "YouTube video streaming", "category": "Streaming"},
    "youtube.com": {"owner": "Google", "purpose": "YouTube", "category": "Streaming"},
    "ytimg.com": {"owner": "Google", "purpose": "YouTube images", "category": "Streaming"},
    "doubleclick.net": {"owner": "Google", "purpose": "Advertising / ad tracking", "category": "Ads / tracking"},
    "google-analytics.com": {"owner": "Google", "purpose": "Website analytics (tracking)",
                             "category": "Ads / tracking"},
    "googletagmanager.com": {"owner": "Google", "purpose": "Website tracking scripts", "category": "Ads / tracking"},
    "gmail.com": {"owner": "Google", "purpose": "Gmail", "category": "Email"},
    "1e100.net": {"owner": "Google", "purpose": "Google server reverse-DNS names", "category": "Cloud infrastructure"},
    # --- Security vendors
    "mcafee.com": {"owner": "McAfee", "purpose": "McAfee antivirus cloud lookups and updates",
                   "category": "Security software"},
    "mcafee.net": {"owner": "McAfee", "purpose": "McAfee antivirus services", "category": "Security software"},
    "trellix.com": {"owner": "Trellix", "purpose": "Security software", "category": "Security software"},
    "smartscreen.microsoft.com": {"owner": "Microsoft", "purpose": "SmartScreen reputation checks",
                                  "category": "Security software"},
    # --- Certificates (OCSP / CRL are HTTP by design and signed)
    "globalsign.com": {"owner": "GlobalSign", "purpose": "Certificate authority - OCSP/CRL certificate checks",
                       "category": "Certificate checks", "safe_over_http": True},
    "digicert.com": {"owner": "DigiCert", "purpose": "Certificate authority - OCSP/CRL certificate checks",
                     "category": "Certificate checks", "safe_over_http": True},
    "sectigo.com": {"owner": "Sectigo", "purpose": "Certificate authority - OCSP/CRL checks",
                    "category": "Certificate checks", "safe_over_http": True},
    "lencr.org": {"owner": "Let's Encrypt", "purpose": "Certificate authority - OCSP/CRL checks",
                  "category": "Certificate checks", "safe_over_http": True},
    "pki.goog": {"owner": "Google Trust Services", "purpose": "Certificate authority - OCSP/CRL checks",
                 "category": "Certificate checks", "safe_over_http": True},
    "usertrust.com": {"owner": "Sectigo", "purpose": "Certificate checks", "category": "Certificate checks",
                      "safe_over_http": True},
    "entrust.net": {"owner": "Entrust", "purpose": "Certificate checks", "category": "Certificate checks",
                    "safe_over_http": True},
    # --- Apps seen on this laptop / common apps
    "grammarly.com": {"owner": "Grammarly", "purpose": "Grammarly writing assistant - sends typed text for checking",
                      "category": "App (privacy-relevant)"},
    "grammarly.io": {"owner": "Grammarly", "purpose": "Grammarly services", "category": "App (privacy-relevant)"},
    "whatsapp.net": {"owner": "Meta", "purpose": "WhatsApp messaging", "category": "Communication"},
    "whatsapp.com": {"owner": "Meta", "purpose": "WhatsApp", "category": "Communication"},
    "facebook.com": {"owner": "Meta", "purpose": "Facebook", "category": "Social"},
    "fbcdn.net": {"owner": "Meta", "purpose": "Facebook/Instagram content", "category": "CDN"},
    "instagram.com": {"owner": "Meta", "purpose": "Instagram", "category": "Social"},
    "discord.com": {"owner": "Discord", "purpose": "Discord chat", "category": "Communication"},
    "discord.gg": {"owner": "Discord", "purpose": "Discord invites", "category": "Communication"},
    "discordapp.com": {"owner": "Discord", "purpose": "Discord", "category": "Communication"},
    "telegram.org": {"owner": "Telegram", "purpose": "Telegram messaging", "category": "Communication"},
    "zoom.us": {"owner": "Zoom", "purpose": "Zoom meetings", "category": "Communication"},
    "spotify.com": {"owner": "Spotify", "purpose": "Spotify", "category": "Streaming"},
    "netflix.com": {"owner": "Netflix", "purpose": "Netflix", "category": "Streaming"},
    "lenovo.com": {"owner": "Lenovo", "purpose": "Lenovo Vantage / driver updates", "category": "Vendor"},
    "anthropic.com": {"owner": "Anthropic", "purpose": "Claude", "category": "AI assistant"},
    "claude.ai": {"owner": "Anthropic", "purpose": "Claude", "category": "AI assistant"},
    "openai.com": {"owner": "OpenAI", "purpose": "ChatGPT", "category": "AI assistant"},
    "chatgpt.com": {"owner": "OpenAI", "purpose": "ChatGPT", "category": "AI assistant"},
    "ollama.com": {"owner": "Ollama", "purpose": "Ollama models and updates", "category": "AI tools"},
    "tryhackme.com": {"owner": "TryHackMe", "purpose": "Cybersecurity training", "category": "Learning"},
    "splunk.com": {"owner": "Splunk (Cisco)", "purpose": "Splunk website / downloads", "category": "Security software"},
    "python.org": {"owner": "Python Software Foundation", "purpose": "Python downloads", "category": "Developer tools"},
    "pypi.org": {"owner": "Python Software Foundation", "purpose": "Python package index (pip)",
                 "category": "Developer tools"},
    "pythonhosted.org": {"owner": "Python Software Foundation", "purpose": "pip package downloads",
                         "category": "Developer tools"},
    "mozilla.org": {"owner": "Mozilla", "purpose": "Firefox services", "category": "Browser"},
    "mozilla.net": {"owner": "Mozilla", "purpose": "Firefox updates and services", "category": "Browser"},
    "firefox.com": {"owner": "Mozilla", "purpose": "Firefox", "category": "Browser"},
    # --- CDNs / infrastructure
    "cloudflare.com": {"owner": "Cloudflare", "purpose": "CDN / security proxy", "category": "CDN"},
    "cloudflare-dns.com": {"owner": "Cloudflare", "purpose": "DNS over HTTPS (1.1.1.1)", "category": "DNS"},
    "akamaiedge.net": {"owner": "Akamai", "purpose": "Content delivery network", "category": "CDN"},
    "akamaized.net": {"owner": "Akamai", "purpose": "Content delivery network", "category": "CDN"},
    "akamai.net": {"owner": "Akamai", "purpose": "Content delivery network", "category": "CDN"},
    "edgekey.net": {"owner": "Akamai", "purpose": "Content delivery network", "category": "CDN"},
    "cloudfront.net": {"owner": "Amazon", "purpose": "AWS content delivery network", "category": "CDN"},
    "amazonaws.com": {"owner": "Amazon", "purpose": "AWS cloud services", "category": "Cloud"},
    "fastly.net": {"owner": "Fastly", "purpose": "Content delivery network", "category": "CDN"},
    "apple.com": {"owner": "Apple", "purpose": "Apple services", "category": "Vendor"},
    "icloud.com": {"owner": "Apple", "purpose": "iCloud", "category": "Cloud"},
    # --- Local network names
    "local": {"owner": "Your network", "purpose": "Local device discovery (mDNS)", "category": "Local"},
    "lan": {"owner": "Your network", "purpose": "Local network name", "category": "Local"},
}

# Hostname prefixes that indicate certificate checks regardless of the vendor.
CERT_CHECK_PREFIXES = ("ocsp.", "crl.", "ocsp2.", "status.")


def lookup(domain: Optional[str]) -> Optional[Dict]:
    """Return what Jarvis knows about a domain (longest matching suffix), or None."""
    if not domain:
        return None
    domain = domain.lower().rstrip(".")
    labels = domain.split(".")
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in KNOWN_DOMAINS:
            return {"domain": candidate, **KNOWN_DOMAINS[candidate]}
    if domain.startswith(CERT_CHECK_PREFIXES):
        return {"domain": domain, "owner": "Certificate authority", "category": "Certificate checks",
                "purpose": "Certificate revocation check (OCSP/CRL)", "safe_over_http": True}
    return None


def describe(domain: str) -> str:
    """One sentence about a domain, for the report and for Jarvis to say."""
    info = lookup(domain)
    if info is None:
        return (f"{domain} is not in my notes. That doesn't mean it's bad - check which program "
                "contacted it, and look it up on a reputation site like VirusTotal.")
    return f"{domain} belongs to {info['owner']}: {info['purpose']} ({info['category']})."


def is_safe_over_http(domain: Optional[str]) -> bool:
    info = lookup(domain)
    return bool(info and info.get("safe_over_http"))
