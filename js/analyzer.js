/* Scam Shield — the analysis engine.
 *
 * Pure functions, no DOM, no network. Given a URL or a message, it returns a
 * list of concrete "red flags" with plain-language explanations and an overall
 * risk level. This is a *heuristic* helper — it spots the tricks scammers
 * commonly use. It can't promise a link is safe, and a clean result is not a
 * guarantee. When in doubt, don't click.
 *
 * Works in the browser (as window.ScamShield) and in Node (module.exports) so
 * the same logic can be unit-tested.
 */
(function (root) {
  "use strict";

  // Brands frequently impersonated in phishing.
  var BRANDS = [
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "google",
    "gmail", "amazon", "netflix", "facebook", "instagram", "whatsapp", "meta",
    "visa", "mastercard", "hsbc", "chase", "wellsfargo", "citibank", "bank",
    "dhl", "fedex", "ups", "usps", "irs", "gov", "paypa1", "linkedin", "steam",
    "coinbase", "binance", "vodafone", "etisalat", "orange", "instapay", "fawry"
  ];

  // TLDs disproportionately used for abuse / free domains.
  var RISKY_TLDS = [
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "country", "gdn",
    "work", "click", "link", "loan", "win", "review", "kim", "men", "stream",
    "download", "racing", "party", "date", "faith", "science", "rest", "lol"
  ];

  var SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "t.ly", "rebrand.ly", "bit.do", "soo.gd"
  ];

  function flag(severity, title, detail) {
    return { severity: severity, title: title, detail: detail };
  }

  function isIpHost(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.indexOf("[") === 0;
  }

  /* -------- URL analysis -------- */
  function analyzeUrl(raw) {
    var flags = [];
    var input = raw.trim();
    var hadScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(input);

    var url;
    try {
      url = new URL(hadScheme ? input : "http://" + input);
    } catch (e) {
      return { type: "url", flags: [flag("low", "Not a valid web address",
        "This doesn't look like a normal link, so it couldn't be checked.")], level: "unknown" };
    }

    var host = url.hostname.toLowerCase();
    var labels = host.split(".");
    var tld = labels[labels.length - 1];
    var path = (url.pathname + url.search).toLowerCase();

    // 1. Credentials in the URL (user@host trick)
    if (url.username || input.indexOf("@") > -1 && input.indexOf("@") < input.indexOf(host) + host.length) {
      if (url.username) {
        flags.push(flag("high", "Hidden destination using the “@” trick",
          "Everything before the “@” is ignored by browsers. Scammers put a trusted-looking name there to hide where the link really goes: " + host + "."));
      }
    }

    // 2. Raw IP address instead of a domain
    if (isIpHost(host)) {
      flags.push(flag("high", "Uses a raw IP address, not a domain",
        "Real companies use names like example.com, not bare numbers like " + host + ". This is a common way to hide a malicious server."));
    }

    // 3. Punycode / homograph
    if (host.indexOf("xn--") > -1) {
      flags.push(flag("high", "Disguised characters in the address",
        "The address uses encoded characters (xn--) that can make a fake domain look identical to a real one (e.g. a Cyrillic “а” instead of a Latin “a”)."));
    }

    // 4. No HTTPS (only meaningful if a scheme was actually given)
    if (hadScheme && url.protocol === "http:") {
      flags.push(flag("medium", "Connection is not secure (no HTTPS)",
        "Data sent to this site isn't encrypted. Legitimate login or payment pages always use https://."));
    }

    // 5. Brand name in a domain that isn't that brand's
    var registrable = labels.slice(-2).join(".");
    BRANDS.forEach(function (brand) {
      if (host.indexOf(brand) > -1 && registrable.indexOf(brand) !== 0) {
        flags.push(flag("high", "Pretends to be “" + brand + "”",
          "The trusted name “" + brand + "” appears in the address, but the real domain is “" + registrable + "”. The part right before the final “.xxx” is what counts — and it isn't " + brand + "."));
      }
    });

    // 6. Risky TLD
    if (RISKY_TLDS.indexOf(tld) > -1) {
      flags.push(flag("medium", "Unusual domain ending “." + tld + "”",
        "This ending is cheap or free to register and is heavily used for scams. Treat “." + tld + "” links with extra caution."));
    }

    // 7. URL shortener
    if (SHORTENERS.indexOf(registrable) > -1) {
      flags.push(flag("medium", "Shortened link hides the real destination",
        "Short links like this don't show where you'll actually end up. Preview it (many shorteners allow adding “+” to the end) before trusting it."));
    }

    // 8. Excessive subdomains
    if (labels.length >= 5) {
      flags.push(flag("medium", "Suspiciously many sub-parts in the address",
        "A long chain like a.b.c.d.example.com is often used to bury the real domain and confuse you."));
    }

    // 9. Lots of hyphens / digits in the host
    if ((host.match(/-/g) || []).length >= 3) {
      flags.push(flag("low", "Many hyphens in the domain",
        "Names like “secure-login-account-verify.com” are a common phishing pattern."));
    }

    // 10. Scare/lure words in the path or host
    var lureWords = ["login", "verify", "secure", "account", "update", "confirm",
      "signin", "password", "bank", "wallet", "unlock", "suspend", "gift", "bonus"];
    var found = lureWords.filter(function (w) { return (host + path).indexOf(w) > -1; });
    if (found.length >= 2) {
      flags.push(flag("low", "Urgent “security” wording in the link",
        "Words like " + found.slice(0, 3).map(function (w) { return "“" + w + "”"; }).join(", ") + " are used to make you act before you think."));
    }

    return finalize("url", flags);
  }

  /* -------- Message / SMS analysis -------- */
  function analyzeMessage(text) {
    var flags = [];
    var lower = text.toLowerCase();

    var patterns = [
      { re: /\b(otp|one[\s-]?time|verification code|pin|cvv|password|passcode)\b/i,
        sev: "high", title: "Asks for a code, PIN or password",
        detail: "No real bank or company will ever ask you to share an OTP, PIN, CVV or password. This is the single biggest sign of a scam." },
      { re: /\b(suspend|locked|deactivat|unusual activity|verify your account|confirm your identity)\b/i,
        sev: "high", title: "Threatens to lock or suspend your account",
        detail: "Creating fear and urgency about your account is a classic pressure tactic to make you click without checking." },
      { re: /\b(you('| ?ha)ve won|congratulations|claim your|prize|lottery|gift card|reward|free)\b/i,
        sev: "medium", title: "Promises a prize, reward or something free",
        detail: "Unexpected winnings you never entered for are almost always bait." },
      { re: /\b(urgent|immediately|right now|within \d+ ?(hours|minutes|hrs)|act now|final notice|expires? (today|soon))\b/i,
        sev: "medium", title: "Creates false urgency",
        detail: "Pressuring you to act “right now” is designed to stop you from thinking it through or verifying." },
      { re: /\b(gift cards?|google play|itunes|steam card|bitcoin|crypto|wire transfer|western union)\b/i,
        sev: "high", title: "Wants payment by gift card or crypto",
        detail: "Legitimate organisations never demand payment in gift cards or cryptocurrency. This is a hallmark of fraud." },
      { re: /\b(dear (customer|user|client|member)|valued customer)\b/i,
        sev: "low", title: "Generic greeting instead of your name",
        detail: "Real companies that have your account usually use your actual name." },
      { re: /\b(click (here|below|the link)|tap (here|the link)|follow this link)\b/i,
        sev: "low", title: "Pushes you to click a link",
        detail: "Combined with urgency, a “click here now” instruction is a red flag." }
    ];

    patterns.forEach(function (p) {
      if (p.re.test(lower)) flags.push(flag(p.sev, p.title, p.detail));
    });

    // Pull any URLs out of the message and analyse them too.
    var urlRe = /\b((?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s]*)?)/gi;
    var matches = text.match(urlRe) || [];
    var linkFlags = [];
    matches.slice(0, 5).forEach(function (m) {
      var r = analyzeUrl(m);
      r.flags.forEach(function (f) {
        linkFlags.push(flag(f.severity, "Link “" + m + "”: " + f.title, f.detail));
      });
    });
    flags = flags.concat(linkFlags);

    return finalize("message", flags);
  }

  /* -------- scoring -------- */
  function finalize(type, flags) {
    var high = flags.filter(function (f) { return f.severity === "high"; }).length;
    var medium = flags.filter(function (f) { return f.severity === "medium"; }).length;
    var low = flags.filter(function (f) { return f.severity === "low"; }).length;

    var level;
    if (high >= 1 || medium >= 3) level = "high";
    else if (medium >= 1 || low >= 2) level = "medium";
    else if (low === 1) level = "low";
    else level = "clean";

    return { type: type, flags: flags, level: level,
      counts: { high: high, medium: medium, low: low } };
  }

  /* -------- dispatcher -------- */
  function analyze(input) {
    var text = (input || "").trim();
    if (!text) return { type: "empty", flags: [], level: "clean", counts: { high: 0, medium: 0, low: 0 } };
    // Looks like a single bare URL? Treat as URL. Otherwise treat as a message.
    var looksLikeUrl = /^(https?:\/\/)?[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(text) && text.indexOf(" ") === -1;
    return looksLikeUrl ? analyzeUrl(text) : analyzeMessage(text);
  }

  var api = { analyze: analyze, analyzeUrl: analyzeUrl, analyzeMessage: analyzeMessage };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.ScamShield = api;
})(typeof window !== "undefined" ? window : globalThis);
