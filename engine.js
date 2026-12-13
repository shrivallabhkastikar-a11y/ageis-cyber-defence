/* ==========================================================================
   AEGIS Cyber Intelligence Engine (Client + Optional Java/Python/IBM API)
   ========================================================================== */
(function (global) {
  const RULES = [
    {
      id: 'R-URGENCY',
      name: 'Urgency / Panic Trigger',
      regex: /\b(urgent|immediately|suspended|blocked|within\s+\d+\s*(hours?|hrs?|minutes?)|final\s+warning|action\s+required)\b/gi,
      weight: 26,
      explanation: 'Attackers create artificial time pressure to rush victims into bypassing verification.'
    },
    {
      id: 'R-CREDENTIAL',
      name: 'Credential / KYC / OTP Solicitation',
      regex: /\b(kyc|otp|pin|cvv|password|verify\s+(your\s+)?account|update\s+pan|aadhaar|ssn|login\s+now)\b/gi,
      weight: 28,
      explanation: 'Legitimate institutions never ask for OTPs, PINs, or urgent credential re-entry via unsolicited links.'
    },
    {
      id: 'R-PRIZE',
      name: 'Financial Bait / Refund / Lottery',
      regex: /\b(won|lottery|cashback|prize|refund\s+pending|claim\s+now|bonus|free\s+gift)\b/gi,
      weight: 22,
      explanation: 'Unsolicited rewards or fake refund alerts frequently lure users into approve-to-pay traps.'
    },
    {
      id: 'R-SHORTLINK',
      name: 'Shortened / Obfuscated URL',
      regex: /(https?:\/\/)?(bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd|cutt\.ly|goo\.gl)\/\S+/gi,
      weight: 24,
      explanation: 'URL shorteners conceal the real destination domain from inspection.'
    },
    {
      id: 'R-SUSPICIOUS-DOMAIN',
      name: 'Untrusted / Lookalike Domain Pattern',
      regex: /https?:\/\/[^\s]*?(verify|secure-login|update-kyc|bank-alert|paytm-bonus|hdfc-kyc|sbi-online-help)[^\s]*/gi,
      weight: 30,
      explanation: 'Lookalike hyphenated domains mimic trusted banking or government portals.'
    },
    {
      id: 'R-REMOTE',
      name: 'Remote Access / Screen-Share Tool',
      regex: /\b(anydesk|teamviewer|quicksupport|rustdesk|screen\s*share)\b/gi,
      weight: 32,
      explanation: 'Scammers request remote access apps to steal banking sessions or OTPs live.'
    }
  ];

  function analyzeContent(text, channel = 'SMS / WhatsApp', engine = 'hybrid') {
    const raw = (text || '').trim();
    const indicators = [];
    let score = 0;

    if (!raw) {
      return {
        score: 0,
        riskLevel: 'LOW',
        automatedVerdict: 'CLEAR',
        ibmSentiment: 'Neutral',
        indicators: [],
        limitationNote: 'No input provided.'
      };
    }

    RULES.forEach((rule) => {
      const matches = raw.match(rule.regex);
      if (matches && matches.length > 0) {
        score += rule.weight;
        indicators.push({
          id: rule.id,
          title: rule.name,
          severity: rule.weight >= 28 ? 'HIGH' : 'MEDIUM',
          weight: rule.weight,
          matched: [...new Set(matches.map((m) => m.trim()))].slice(0, 4).join(', '),
          explanation: rule.explanation
        });
      }
    });

    // Hybrid IBM Watson NLU heuristic simulation: context-aware dampening check
    let ibmNluNote = 'IBM NLU Heuristic: Not enabled (Rules-Only mode)';
    let falsePositiveHint = false;

    if (engine === 'hybrid') {
      const hasOfficialDomain = /https:\/\/([a-z0-9-]+\.)*(gov\.in|edu|ac\.in|sbi\.co\.in|hdfcbank\.com|icicibank\.com|irs\.gov|microsoft\.com)\b/i.test(raw);
      const warnsNoOtp = /never\s+(shares?|asks?\s+for)\s+(otp|pin|password)/i.test(raw);
      if (hasOfficialDomain || warnsNoOtp) {
        falsePositiveHint = true;
        ibmNluNote = 'IBM NLU Context Signal: Detected verified institutional domain or anti-fraud disclaimer. Automated rules may produce a FALSE POSITIVE here — human review recommended.';
      } else if (score >= 45) {
        ibmNluNote = 'IBM NLU Context Signal: High-manipulation / coercive intent detected (sentiment: Fear/Urgency).';
      } else {
        ibmNluNote = 'IBM NLU Context Signal: Low social-engineering pressure.';
      }
    }

    score = Math.min(100, score);
    let riskLevel = 'LOW';
    let automatedVerdict = 'SAFE';
    if (score >= 55) {
      riskLevel = 'HIGH';
      automatedVerdict = 'FLAGGED_HIGH_RISK';
    } else if (score >= 25) {
      riskLevel = 'MEDIUM';
      automatedVerdict = 'FLAGGED_SUSPICIOUS';
    }

    return {
      score,
      riskLevel,
      automatedVerdict,
      channel,
      engine,
      ibmNluNote,
      falsePositiveHint,
      indicators,
      limitationNote: 'Automated rule-based scanners match keywords without full real-world context; legitimate notices containing security terms can be false positives.'
    };
  }

  function analyzeQrPayload(payload) {
    const raw = (payload || '').trim();
    const findings = [];
    let score = 0;

    if (!raw) return { score: 0, riskLevel: 'LOW', findings: [], parsed: {} };

    const isUpi = /^upi:\/\/pay/i.test(raw);
    const parsed = { type: isUpi ? 'UPI Payment URI' : /^https?:\/\//i.test(raw) ? 'Web URL' : 'Text / Raw Payload' };

    if (isUpi) {
      const qIdx = raw.indexOf('?');
      const params = new URLSearchParams(qIdx >= 0 ? raw.slice(qIdx + 1) : '');
      parsed.pa = params.get('pa') || '(missing)';
      parsed.pn = params.get('pn') || '(unspecified)';
      parsed.am = params.get('am') || '(editable by attacker)';
      parsed.tn = params.get('tn') || '';

      if (/cashback|refund|prize|lottery|kyc|helpdesk|support/i.test(parsed.pa + ' ' + parsed.pn + ' ' + parsed.tn)) {
        score += 45;
        findings.push('Suspicious payee VPA or note claims cashback/refund/KYC — scanning a QR always PAYS money, never receives refunds.');
      }
      if (!params.get('am')) {
        score += 15;
        findings.push('No fixed amount (`am`) locked in QR; verify exact figure before entering UPI PIN.');
      }
      if (/@(ybl|okicici|oksbi|paytm|okaxis)$/i.test(parsed.pa) && /merchant|official|bank/i.test(parsed.pn) && !/verified/i.test(raw)) {
        score += 18;
        findings.push('Personal/generic VPA handle paired with an official-sounding display name (`pn`).');
      }
    } else if (/^http:\/\//i.test(raw)) {
      score += 35;
      findings.push('Insecure unencrypted HTTP link inside QR code.');
    }

    if (/(bit\.ly|tinyurl\.com|rb\.gy|t\.co|cutt\.ly)/i.test(raw)) {
      score += 35;
      findings.push('Obfuscated URL shortener hides actual payment/phishing destination.');
    }
    if (/(verify|kyc|login|update-bank|claim)/i.test(raw)) {
      score += 28;
      findings.push('Phishing keywords detected in QR target URI.');
    }

    score = Math.min(100, score);
    const riskLevel = score >= 50 ? 'HIGH' : score >= 20 ? 'MEDIUM' : 'LOW';
    if (findings.length === 0) findings.push('No malicious URI patterns detected. Still verify merchant name on your payment app.');
    return { score, riskLevel, findings, parsed };
  }

  function analyzeEmailHeaders(rawHeaders) {
    const text = rawHeaders || '';
    const getHeader = (name) => {
      const m = text.match(new RegExp(`^${name}:\\s*(.+)$`, 'im'));
      return m ? m[1].trim() : '';
    };
    const extractDomain = (val) => {
      const m = val.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
      return m ? m[1].toLowerCase() : '';
    };

    const from = getHeader('From');
    const replyTo = getHeader('Reply-To');
    const returnPath = getHeader('Return-Path');
    const authResults = getHeader('Authentication-Results') || text;
    const receivedCount = (text.match(/^Received:/gim) || []).length;

    const fromDom = extractDomain(from);
    const replyDom = extractDomain(replyTo);
    const returnDom = extractDomain(returnPath);

    const issues = [];
    let score = 0;

    if (!from) {
      issues.push('Missing `From:` header.');
      score += 20;
    }
    if (replyDom && fromDom && replyDom !== fromDom) {
      score += 30;
      issues.push(`Sender mismatch: From domain (${fromDom}) differs from Reply-To (${replyDom}).`);
    }
    if (returnDom && fromDom && returnDom !== fromDom) {
      score += 25;
      issues.push(`Envelope mismatch: From (${fromDom}) differs from Return-Path (${returnDom}).`);
    }
    if (/spf=(fail|softfail|none)/i.test(authResults)) {
      score += 28;
      issues.push('SPF check failed or missing — sending server is not authorized by domain.');
    }
    if (/dkim=(fail|none)/i.test(authResults)) {
      score += 22;
      issues.push('DKIM signature failed or absent — message integrity unverified.');
    }
    if (/dmarc=(fail|none)/i.test(authResults)) {
      score += 25;
      issues.push('DMARC policy failed — high likelihood of domain spoofing.');
    }

    score = Math.min(100, score);
    const verdict = score >= 50 ? 'HIGH RISK (SPOOFING LIKELY)' : score >= 20 ? 'CAUTION' : 'AUTHENTICATED / LOW RISK';
    if (issues.length === 0) issues.push('SPF, DKIM, DMARC, and sender domains align cleanly.');

    return {
      score,
      verdict,
      fields: { from, replyTo, returnPath, fromDom, replyDom, returnDom, receivedCount },
      issues
    };
  }

  function evaluatePassword(pw) {
    const s = pw || '';
    if (!s) return { score: 0, label: 'Empty', entropy: 0, crackTime: '0s', checks: [], warnings: [] };

    let pool = 0;
    const hasLower = /[a-z]/.test(s);
    const hasUpper = /[A-Z]/.test(s);
    const hasDigit = /\d/.test(s);
    const hasSymbol = /[^a-zA-Z0-9]/.test(s);
    if (hasLower) pool += 26;
    if (hasUpper) pool += 26;
    if (hasDigit) pool += 10;
    if (hasSymbol) pool += 33;

    const entropy = Math.round(s.length * Math.log2(Math.max(pool, 1)));
    const warnings = [];
    if (/^(123456|password|qwerty|admin|letmein|welcome|india123)/i.test(s)) {
      warnings.push('Matches an extremely common breached password pattern.');
    }
    if (/(.)\1{2,}/.test(s)) warnings.push('Contains 3+ repeated consecutive characters.');
    if (s.length < 12) warnings.push('Shorter than 12 characters (NIST recommends 12+ or a multi-word passphrase).');

    let score = Math.min(100, Math.round((entropy / 85) * 100));
    if (warnings.length > 0 && warnings[0].includes('breached')) score = Math.min(score, 18);

    let label = 'Very Weak';
    if (score >= 80) label = 'Strong / Vault Grade';
    else if (score >= 60) label = 'Good';
    else if (score >= 38) label = 'Moderate';
    else if (score >= 20) label = 'Weak';

    const guessesPerSec = 1e10;
    const seconds = Math.pow(2, Math.min(entropy, 90)) / guessesPerSec;
    let crackTime = '< 1 second';
    if (seconds > 3.15e10) crackTime = 'Centuries+';
    else if (seconds > 3.15e7) crackTime = `${Math.round(seconds / 3.15e7)} years`;
    else if (seconds > 86400) crackTime = `${Math.round(seconds / 86400)} days`;
    else if (seconds > 3600) crackTime = `${Math.round(seconds / 3600)} hours`;
    else if (seconds > 60) crackTime = `${Math.round(seconds / 60)} minutes`;

    return {
      score,
      label,
      entropy,
      crackTime,
      checks: [
        { ok: s.length >= 12, text: 'At least 12 characters' },
        { ok: hasLower && hasUpper, text: 'Mixed uppercase & lowercase' },
        { ok: hasDigit, text: 'Includes numbers' },
        { ok: hasSymbol, text: 'Includes special symbols' },
        { ok: warnings.length === 0, text: 'No common pattern / repetition warnings' }
      ],
      warnings
    };
  }

  async function tryBackendAnalyze(payload) {
    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      if (res.ok) return await res.json();
    } catch (_) {
      // Static / GitHub Pages fallback
    }
    return null;
  }

  global.AegisEngine = {
    analyzeContent,
    analyzeQrPayload,
    analyzeEmailHeaders,
    evaluatePassword,
    tryBackendAnalyze
  };
})(window);
