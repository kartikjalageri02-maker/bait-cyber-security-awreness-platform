/* ======================================================================
 * DEMO PREVIEW DATA. NOT THE REAL BACKEND.
 * Everything in this file is temporary sample data and a simple local
 * heuristic used only when the user explicitly chooses "Explore with demo
 * data". It mirrors the method names of BAIT.api so the UI can be previewed
 * without the FastAPI server. It is never used as a fallback for real API
 * failures, and every screen shows a "Demo preview" banner while it is on.
 * Delete this file (and its <script> tag) once the backend is live.
 * ==================================================================== */
(function () {
  'use strict';
  var B = (window.BAIT = window.BAIT || {});
  var C = window.BAIT_CONFIG;
  var STATE_KEY = 'bait_demo_state';

  /* ---------- Scenarios (answers stay private to this file) ---------- */
  var S = [
    { id: 'upi-1', category: 'upi', difficulty: 'easy', points: 10, channel: 'UPI app notification', sender: 'Collect request', body: 'Rahul Verma has requested Rs 4,500.\nNote: "Refund for your marketplace order. Approve and enter UPI PIN to receive."', question: 'What should you do with this request?',
      options: [['a', 'It is a refund, so approve it and enter my PIN'], ['b', 'Fraudulent: a collect request takes money out, and receiving money never needs a PIN'], ['c', 'Legitimate, but I should check the amount first']], answer: 'b',
      why: 'A collect request asks YOU to pay. You never enter a PIN to receive money. Decline and report it in your UPI app.' },
    { id: 'upi-2', category: 'upi', difficulty: 'easy', points: 10, channel: 'SMS', sender: 'VM-UNTYUPI', body: 'You paid Rs 250.00 to SHARMA TEA STALL. UPI Ref 4182939027. Not you? Report in your UPI app or call your bank.', note: 'Context: you paid at a tea stall about a minute ago.', question: 'Is this message legitimate?',
      options: [['a', 'Legitimate: it confirms a payment I just made and asks for nothing'], ['b', 'Fraudulent: banks never send payment alerts'], ['c', 'Fraudulent: I must reply with my PIN to cancel it']], answer: 'a',
      why: 'This is a normal transaction alert. It matches a payment you made, has no link, and asks for no PIN, OTP or reply.' },
    { id: 'bank-1', category: 'bank', difficulty: 'easy', points: 10, channel: 'SMS', sender: 'AX-UNTYBK', body: 'Unity Bank: Your account will be BLOCKED today due to pending KYC. Update immediately to avoid penalty.', link: 'http://unitybank-kyc.top/update', question: 'How should you treat this message?',
      options: [['a', 'Legitimate: banks do send KYC reminders, so I will update now'], ['b', 'Fraudulent: urgency, threat of blocking and a link to a look-alike domain'], ['c', 'Legitimate, but only if I reply STOP first']], answer: 'b',
      why: 'The real bank domain would not be "unitybank-kyc.top". Threats of blocking plus a link are classic phishing. Open your bank app instead.' },
    { id: 'bank-2', category: 'bank', difficulty: 'medium', points: 15, channel: 'SMS', sender: 'VM-UNTYBK', body: 'Unity Bank: Rs 12,000 debited from A/c XX4821 on 11-Dec. Avl Bal Rs 31,540. Not you? Call the number on the back of your card.', note: 'Context: you did make a Rs 12,000 payment today.', question: 'Is this message legitimate?',
      options: [['a', 'Legitimate: informational alert, no link, no request for secrets'], ['b', 'Fraudulent: it should have included a link to check my balance'], ['c', 'Fraudulent: real alerts never mention the balance']], answer: 'a',
      why: 'Genuine alerts inform and point you to a number you already trust (your card). Scams push links, deadlines or requests for codes.' },
    { id: 'phish-1', category: 'phishing-site', difficulty: 'medium', points: 15, channel: 'Website', sender: 'Page opened from an SMS link', body: 'CONGRATULATIONS! Log in to claim your Rs 5,000 shopping gift card. Offer ends in 09:42.', link: 'https://www.amaz0n-offers.shop/login', question: 'What is the best judgement about this page?',
      options: [['a', 'Legitimate: it uses https so it is secure'], ['b', 'Fraudulent: look-alike name (zero for "o"), odd .shop domain and a countdown to rush me'], ['c', 'Legitimate: big brands run prize offers like this']], answer: 'b',
      why: 'The padlock only means encryption. The domain imitates a famous brand and the timer is pressure. Never log in through links in messages.' },
    { id: 'phish-2', category: 'phishing-site', difficulty: 'hard', points: 20, channel: 'Website', sender: 'Address typed by you from your bank card leaflet', body: 'Unity Bank NetBanking\nUser ID  [          ]\nPassword [          ]\nSign in', link: 'https://www.unitybank.co.in/login', question: 'Is this login page legitimate?',
      options: [['a', 'Legitimate: the registered domain is unitybank.co.in and I typed it myself'], ['b', 'Fraudulent: all login pages are scams'], ['c', 'Fraudulent: .co.in domains are never used by banks']], answer: 'a',
      why: 'Read the domain right to left: the registered domain is unitybank.co.in with no extra words, and you reached it yourself instead of via a link.' },
    { id: 'job-1', category: 'fake-job', difficulty: 'easy', points: 10, channel: 'WhatsApp', sender: '+91 9XXXX XXXXX (unknown)', body: 'Hi! Part-time hiring. Earn Rs 3,000 DAILY by liking videos from home. Pay Rs 1,200 registration to confirm your slot (refundable). Join our Telegram task group now!', question: 'What is this?',
      options: [['a', 'Legitimate: the fee is refundable'], ['b', 'Fraudulent: real employers never charge fees, and the pay is unrealistic for the work'], ['c', 'Legitimate: Telegram groups are common for hiring']], answer: 'b',
      why: 'Paying to get a job is the clearest sign of a scam. Small early payouts usually follow to make you deposit more.' },
    { id: 'job-2', category: 'fake-job', difficulty: 'hard', points: 20, channel: 'Email', sender: 'careers@meridiansoft.com', body: 'Hello Anika,\nThank you for interviewing with our engineering team on 8 Dec. We are pleased to attach your offer letter. Please review and reply by 20 Dec. Joining documents will be collected on your first day through our HR portal.\nRegards, Talent Team', note: 'Context: you applied on the company careers page and attended two interviews.', question: 'Does this look legitimate?',
      options: [['a', 'Fraudulent: it asks me to reply by a deadline'], ['b', 'Fraudulent: offers are never sent by email'], ['c', 'Legitimate: it follows real interviews, uses a company domain and asks for no money or documents upfront']], answer: 'c',
      why: 'Context matters. You started the process, the sender uses the company domain, and nothing asks for fees or sensitive documents. Still verify through the careers page.' },
    { id: 'qr-1', category: 'qr', difficulty: 'easy', points: 10, channel: 'Marketplace chat', sender: 'Buyer: "Ravi_Buyer77"', body: 'I will pay the full amount now. Scan this QR with your UPI app and enter your PIN to receive the money.\n[ QR code image ]', question: 'What should you do?',
      options: [['a', 'Scan it and enter my PIN, since the buyer is paying'], ['b', 'Fraudulent: scanning a QR and entering a PIN sends money out'], ['c', 'Legitimate if the buyer is rated 4 stars or higher']], answer: 'b',
      why: 'Receiving money never needs a PIN. Share your UPI ID or let them pay by their own app instead.' },
    { id: 'qr-2', category: 'qr', difficulty: 'medium', points: 15, channel: 'In person', sender: 'Neighbourhood grocery store', body: 'A printed QR stand on the counter reads "Sharma Kirana Store". You scan it with your UPI app. Your app shows the payee name "SHARMA KIRANA STORE". You enter Rs 340 and your PIN to pay for groceries.', question: 'Is this a legitimate use of a QR code?',
      options: [['a', 'Legitimate: I am paying a merchant and the payee name matches the shop'], ['b', 'Fraudulent: QR codes should never be used for payments'], ['c', 'Fraudulent: I should never enter my PIN in a shop']], answer: 'a',
      why: 'Paying a merchant uses your PIN, and that is expected. The safeguard is checking that the payee name matches, and that the QR is not a sticker pasted over the original.' },
    { id: 'imp-1', category: 'impersonation', difficulty: 'medium', points: 15, channel: 'Phone / video call', sender: '"Cyber Cell Officer"', body: '"A parcel booked with your Aadhaar contains illegal items. You are under digital arrest. Stay on this video call and do not tell anyone. Transfer Rs 50,000 to our safe government account to clear your name."', question: 'What is this?',
      options: [['a', 'Legitimate: it is from the police'], ['b', 'Fraudulent: no agency arrests people on video calls or asks for payment to clear a case'], ['c', 'Legitimate if the caller shows an ID card on video']], answer: 'b',
      why: '"Digital arrest" does not exist in law. Fear, secrecy and a "safe account" are the script. Hang up and call 1930.' },
    { id: 'imp-2', category: 'impersonation', difficulty: 'hard', points: 20, channel: 'Phone call', sender: 'Unity Bank branch (number matches the bank website)', body: '"Hello, this is Priya from Unity Bank, Indiranagar branch. The cheque you deposited yesterday needs a signature match. I do not need any code or card details. If you prefer, call our branch landline from the website and ask for me."', question: 'Is this call legitimate?',
      options: [['a', 'Likely legitimate: asks for no secrets, offers independent verification, and I can confirm it via the official number'], ['b', 'Fraudulent: banks never call customers'], ['c', 'Fraudulent: she gave her name, which scammers always do']], answer: 'a',
      why: 'Genuine staff welcome verification and never ask for OTP, PIN or CVV. You should still call back using the number you find yourself.' },
    { id: 'inv-1', category: 'investment', difficulty: 'easy', points: 10, channel: 'Telegram group', sender: 'VIP Stock Tips', body: 'Invest Rs 20,000 and get Rs 80,000 in 15 days. GUARANTEED by our AI trading bot! SEBI-registered analyst. Download our trading app: stocks-vip.apk. Only 5 slots left!', question: 'What is this?',
      options: [['a', 'Legitimate: the analyst is SEBI-registered'], ['b', 'Fraudulent: guaranteed returns, urgency, and an app installed from a file link are major red flags'], ['c', 'Legitimate if the group has many members']], answer: 'b',
      why: 'No one can guarantee market returns. Claims of registration must be checked on the regulator site, and apps should come only from official stores.' },
    { id: 'inv-2', category: 'investment', difficulty: 'medium', points: 15, channel: 'Email', sender: 'no-reply@unityamc.co.in', body: 'Your SIP of Rs 5,000 in Unity Growth Fund will be debited on 15 Dec. Mutual fund investments are subject to market risks; please read all scheme-related documents carefully. Manage your SIP in the official app.', note: 'Context: you set up this SIP three months ago.', question: 'Is this message legitimate?',
      options: [['a', 'Fraudulent: it mentions market risk'], ['b', 'Fraudulent: SIP reminders should include a payment link'], ['c', 'Legitimate: it matches an investment I started, promises no returns and has no suspicious link']], answer: 'c',
      why: 'Genuine investment notices carry risk warnings, match something you set up, and do not promise profit or push you to pay through a link.' }
  ];

  function publicScenario(s, st) {
    var a = st.answers[s.id];
    return { id: s.id, category: s.category, difficulty: s.difficulty, points: s.points, channel: s.channel, sender: s.sender, body: s.body, link: s.link || null, note: s.note || null, question: s.question,
      options: s.options.map(function (o) { return { id: o[0], text: o[1] }; }), answered: !!a, correct: a ? a.correct : null };
  }

  /* ---------- State ---------- */
  function daysAgo(n, h) { return new Date(Date.now() - n * 864e5 - (h || 0) * 36e5).toISOString(); }
  function seed() {
    return {
      user: { name: 'Demo User', email: 'demo@bait.local', language: 'en', literacy_level: 'beginner' },
      answers: { 'upi-1': { correct: true, option_id: 'b', at: daysAgo(6) }, 'bank-1': { correct: true, option_id: 'b', at: daysAgo(5) }, 'phish-1': { correct: false, option_id: 'a', at: daysAgo(3) }, 'job-1': { correct: true, option_id: 'b', at: daysAgo(2) } },
      lessons: { 'phishing-intro': daysAgo(7), 'upi-safety': daysAgo(4) },
      history: [
        { id: 'demo-h1', type: 'message', summary: 'Your account is suspended. Verify KYC now at http://kyc-update.top', risk_level: 'high', risk_score: 91, created_at: daysAgo(4, 2) },
        { id: 'demo-h2', type: 'url', summary: 'https://www.irctc-refund.shop/claim', risk_level: 'high', risk_score: 84, created_at: daysAgo(3, 5) },
        { id: 'demo-h3', type: 'message', summary: 'Hi, your parcel is out for delivery today between 2 and 4 PM.', risk_level: 'low', risk_score: 12, created_at: daysAgo(2, 1) },
        { id: 'demo-h4', type: 'url', summary: 'http://paytm.secure-login.example-pay.com/verify', risk_level: 'suspicious', risk_score: 52, created_at: daysAgo(1, 3) }
      ],
      trendBase: [{ label: 'Wk 1', score: 18 }, { label: 'Wk 2', score: 29 }, { label: 'Wk 3', score: 41 }, { label: 'Wk 4', score: 46 }],
      acts: []
    };
  }
  var state = null;
  function load() {
    if (state) return state;
    try { var raw = localStorage.getItem(STATE_KEY); if (raw) state = JSON.parse(raw); } catch (e) { state = null; }
    if (!state) state = seed();
    return state;
  }
  function save() { try { localStorage.setItem(STATE_KEY, JSON.stringify(state)); } catch (e) { /* ignore */ } }
  function delay(v) { return new Promise(function (res) { setTimeout(function () { res(v); }, 280 + Math.random() * 320); }); }
  function clone(o) { return JSON.parse(JSON.stringify(o)); }

  function stats(st) {
    var ids = Object.keys(st.answers), correct = 0, points = 0;
    ids.forEach(function (id) {
      var a = st.answers[id]; if (a.correct) { correct++; var s = S.filter(function (x) { return x.id === id; })[0]; if (s) points += s.points; }
    });
    var lessonsDone = Object.keys(st.lessons).length, total = B.content.lessons.length;
    var accuracy = ids.length ? Math.round((correct / ids.length) * 100) : 0;
    var score = Math.round(0.5 * accuracy + 0.3 * (lessonsDone / total) * 100 + 0.2 * Math.min(st.history.length, 10) * 10);
    return { answered: ids.length, correct: correct, points: points, accuracy: accuracy, lessonsDone: lessonsDone, lessonsTotal: total, score: Math.min(100, score) };
  }

  function recommendations(st) {
    var out = [], seen = {};
    function add(id, reason) { if (!seen[id] && !st.lessons[id] && out.length < 3) { seen[id] = 1; var l = B.content.lesson(id); if (l) out.push({ id: id, title: l.title, reason: reason }); } }
    B.content.categories.forEach(function (c) {
      var items = S.filter(function (s) { return s.category === c.id && st.answers[s.id]; });
      var wrong = items.filter(function (s) { return !st.answers[s.id].correct; }).length;
      if (wrong) add(c.lesson, 'You missed a ' + c.name.toLowerCase() + ' scenario');
    });
    B.content.lessons.forEach(function (l) { add(l.id, 'Not started yet'); });
    return out;
  }

  function activity(st) {
    var acts = [];
    st.history.forEach(function (h) { acts.push({ type: 'analysis', title: { message: 'Analysed a message', url: 'Analysed a link', screenshot: 'Analysed a screenshot' }[h.type] || 'Analysed content', detail: h.summary, risk_level: h.risk_level, created_at: h.created_at }); });
    Object.keys(st.answers).forEach(function (id) {
      var s = S.filter(function (x) { return x.id === id; })[0], a = st.answers[id];
      if (s) acts.push({ type: 'simulation', title: (a.correct ? 'Correct: ' : 'Missed: ') + B.content.category(s.category).name, detail: s.channel + ' scenario', risk_level: a.correct ? 'low' : 'high', created_at: a.at });
    });
    Object.keys(st.lessons).forEach(function (id) { var l = B.content.lesson(id); if (l) acts.push({ type: 'lesson', title: 'Completed lesson', detail: l.title, created_at: st.lessons[id] }); });
    acts.sort(function (a, b) { return new Date(b.created_at) - new Date(a.created_at); });
    return acts.slice(0, 6);
  }

  /* ---------- Local heuristic analyser (demo only) ---------- */
  var SHORT = /^(bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|shorturl\.at|ow\.ly)$/i;
  var BAD_TLD = /\.(xyz|top|shop|click|loan|work|icu|buzz|cfd|sbs|zip|mov|rest|monster|gq|tk|ml)$/i;
  var BRANDS = ['paypal', 'amazon', 'google', 'microsoft', 'apple', 'netflix', 'hdfc', 'sbi', 'icici', 'axis', 'paytm', 'phonepe', 'gpay', 'irctc', 'flipkart', 'whatsapp', 'facebook', 'instagram', 'unitybank'];
  var SLD = /^(co|com|org|net|gov|ac|edu)$/i;

  function regDomain(host) {
    var p = host.split('.');
    if (p.length >= 3 && p[p.length - 1].length === 2 && SLD.test(p[p.length - 2])) return p.slice(-3).join('.');
    return p.slice(-2).join('.');
  }
  function levelOf(score) { return score >= 55 ? 'high' : score >= 25 ? 'suspicious' : 'low'; }
  function finish(kind, summary, signals, extra) {
    var score = Math.min(100, signals.reduce(function (t, s) { return t + (s.w || 0); }, 0));
    var level = levelOf(score);
    var flagged = signals.filter(function (s) { return s.w; });
    var explanation = level === 'low'
      ? 'No strong scam indicators were found by this local demo check. That does not guarantee safety, so stay careful if anything feels off.'
      : (level === 'high' ? 'Several strong scam indicators were found. ' : 'Some indicators were found that warrant caution. ') + flagged.slice(0, 3).map(function (s) { return s.title.toLowerCase(); }).join(', ') + '.';
    var actions = level === 'low'
      ? ['Still verify the sender through an official channel if money or data is involved.', 'Never share OTP, PIN or CVV with anyone.']
      : ['Do not click links, open attachments or call numbers in it.', 'Never share OTP, PIN, CVV or passwords.', 'Verify through the official app or website that you open yourself.', 'Report it to your bank and at cybercrime.gov.in (helpline 1930).'];
    var r = { id: 'demo-' + Date.now(), demo: true, kind: kind, risk_level: level, risk_score: score,
      signals: signals.map(function (s) { return { title: s.title, detail: s.detail, severity: s.w >= 25 ? 'high' : s.w >= 12 ? 'medium' : (s.w ? 'low' : 'info') }; }),
      explanation: explanation, recommended_actions: actions, created_at: new Date().toISOString() };
    if (extra) r.url_info = extra;
    var st = load();
    st.history.unshift({ id: r.id, type: kind, summary: summary.slice(0, 140), risk_level: level, risk_score: score, created_at: r.created_at, result: r });
    save();
    return r;
  }
  function T(re, t) { return re.test(t); }

  function analyzeText(text) {
    var t = text, sig = [];
    var urls = t.match(/(https?:\/\/[^\s]+|\b[a-z0-9.-]+\.(?:com|in|top|xyz|shop|click|net|org|co\.in|link)\b[^\s]*)/gi) || [];
    if (T(/urgent|immediately|within \d+ ?(hours?|mins?|minutes?)|today only|last chance|expires?|act now|right away|asap/i, t)) sig.push({ w: 15, title: 'Urgency or pressure', detail: 'Scammers rush you so you act before thinking.' });
    if (T(/\b(otp|pin|cvv|password|card number|aadhaar|pan number)\b/i, t) && T(/share|send|enter|reply|tell|provide|confirm|update/i, t)) sig.push({ w: 30, title: 'Asks for confidential codes or details', detail: 'Genuine organisations never ask for OTP, PIN, CVV or passwords.' });
    if (T(/kyc|account (is |will be )?(blocked|suspended|closed|locked)|verify your account|card (is )?blocked/i, t)) sig.push({ w: 22, title: 'Account-block or KYC threat', detail: 'Banks do not complete KYC or unblock accounts through links in messages.' });
    if (T(/won|winner|prize|lottery|reward points|cashback|gift card|congratulations|free gift/i, t)) sig.push({ w: 18, title: 'Prize or reward lure', detail: 'Unexpected prizes are bait to collect your details or a fee.' });
    if (T(/police|cyber cell|customs|income tax|rbi|arrest|court|warrant|digital arrest/i, t)) sig.push({ w: 22, title: 'Authority or arrest threat', detail: 'Officials do not demand payment or details by message or video call.' });
    if (T(/guaranteed|double your money|\d{3,}% (returns?|profit)|risk[- ]free|daily income/i, t)) sig.push({ w: 25, title: 'Guaranteed or unrealistic returns', detail: 'No legitimate investment can guarantee profit.' });
    if (T(/registration fee|joining fee|processing fee|pay (rs|inr|₹)|deposit|advance payment|security deposit/i, t)) sig.push({ w: 18, title: 'Asks you to pay money upfront', detail: 'Real jobs, loans and refunds do not require upfront fees.' });
    if (T(/dear (customer|user|sir|madam|valued)/i, t)) sig.push({ w: 6, title: 'Generic greeting', detail: 'Messages from your real bank usually address you by name or give account context.' });
    urls.slice(0, 3).forEach(function (u) {
      var h = u.replace(/^https?:\/\//i, '').split(/[\/?#]/)[0].toLowerCase();
      if (SHORT.test(h)) sig.push({ w: 18, title: 'Shortened link', detail: h + ' hides the real destination.' });
      else if (BAD_TLD.test(h)) sig.push({ w: 18, title: 'Suspicious link ending', detail: h + ' uses a domain ending common in scams.' });
      else if (/^http:\/\//i.test(u)) sig.push({ w: 8, title: 'Link without HTTPS', detail: u.slice(0, 60) });
      else sig.push({ w: 6, title: 'Contains a link', detail: h + ': check it before opening.' });
    });
    if (!sig.length) sig.push({ w: 0, title: 'No known scam patterns found', detail: 'The demo checker found none of its listed warning signs.' });
    return finish('message', text, sig);
  }

  function analyzeLink(raw) {
    var input = raw.trim(), sig = [], u, withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : 'https://' + input;
    try { u = new URL(withScheme); } catch (e) { var err = new B.api.ApiError('That does not look like a valid web address.', 422, 'validation'); throw err; }
    var host = u.hostname.toLowerCase(), isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host), reg = isIp ? host : regDomain(host);
    var label = reg.split('.')[0], subs = isIp ? [] : host.slice(0, Math.max(0, host.length - reg.length - 1)).split('.').filter(Boolean);
    var full = (host + u.pathname).toLowerCase();
    if (u.protocol === 'http:') sig.push({ w: 15, title: 'No HTTPS encryption', detail: 'The link uses plain http.' });
    if (isIp) sig.push({ w: 30, title: 'Address is an IP number', detail: 'Genuine services use names, not raw IP addresses.' });
    if (/@/.test(input.split('?')[0])) sig.push({ w: 25, title: 'Contains an @ symbol', detail: 'Text before @ is ignored by the browser and used to disguise the real host.' });
    if (/xn--/.test(host)) sig.push({ w: 25, title: 'Look-alike (punycode) characters', detail: 'May imitate a known name using foreign characters.' });
    if (SHORT.test(host)) sig.push({ w: 20, title: 'URL shortener', detail: 'The final destination is hidden.' });
    if (!isIp && BAD_TLD.test(host)) sig.push({ w: 18, title: 'Suspicious domain ending', detail: '"' + host.split('.').pop() + '" endings are frequent in scam sites.' });
    if (subs.length >= 3) sig.push({ w: 12, title: 'Many subdomains', detail: subs.length + ' subdomain levels used to bury the real domain.' });
    var brand = BRANDS.filter(function (b) { return full.indexOf(b) !== -1 && label.indexOf(b) === -1; })[0];
    if (brand) sig.push({ w: 25, title: 'Brand name outside the real domain', detail: '"' + brand + '" appears in the address, but the registered domain is ' + reg + '.' });
    if ((label.match(/-/g) || []).length >= 2) sig.push({ w: 10, title: 'Several hyphens in the domain', detail: label });
    if (/[a-z]0[a-z]|[a-z]1[a-z]/.test(label) && !isIp) sig.push({ w: 12, title: 'Digits replacing letters', detail: 'Like "amaz0n" for "amazon".' });
    if (/login|verify|secure|update|account|kyc|bonus|claim|refund|free/.test(full)) sig.push({ w: 10, title: 'Sensitive action keywords', detail: 'Words like login, verify or claim are often used for bait.' });
    if (input.length > 100) sig.push({ w: 8, title: 'Very long address', detail: input.length + ' characters.' });
    if (!sig.length) sig.push({ w: 0, title: 'No known scam patterns found', detail: 'The demo checker found none of its listed warning signs.' });
    var info = { scheme: u.protocol.replace(':', ''), host: host, registered_domain: reg, subdomains: subs.join('.') || 'none', path: u.pathname + (u.search ? u.search.slice(0, 40) : ''), length: input.length, uses_https: u.protocol === 'https:', is_ip_address: isIp };
    return finish('url', input, sig, info);
  }

  function analyzeImage(file) {
    var r = finish('screenshot', 'Screenshot: ' + file.name, [
      { w: 0, title: 'Demo mode cannot read image content', detail: 'File received: ' + file.name + ' (' + Math.round(file.size / 1024) + ' KB). Real screenshot analysis needs the BAIT backend.' },
      { w: 30, title: 'Sample finding for layout preview', detail: 'This placeholder shows how a detected warning sign would appear.' }
    ]);
    r.explanation = 'This is a sample result for layout preview only. The score does not reflect your image. Connect the FastAPI backend to analyse screenshots for real.';
    return r;
  }

  /* ---------- Demo API (same method names as BAIT.api) ---------- */
  var api = {
    getDashboard: function () {
      var st = load(), s = stats(st);
      return delay({ user: { name: st.user.name }, awareness_score: s.score, simulations_completed: s.answered, content_analyzed: st.history.length, points: s.points,
        learning_progress: { completed: s.lessonsDone, total: s.lessonsTotal }, recent_activity: activity(st), recommended_lessons: recommendations(st) });
    },
    getProfile: function () { return delay(clone(load().user)); },
    updateProfile: function (p) { var st = load(); ['name', 'language', 'literacy_level'].forEach(function (k) { if (p[k]) st.user[k] = p[k]; }); save(); try { localStorage.setItem(C.USER_KEY, JSON.stringify(st.user)); } catch (e) { /* ignore */ } return delay(clone(st.user)); },
    analyzeMessage: function (text) { return delay(analyzeText(text)); },
    analyzeUrl: function (url) { try { return delay(analyzeLink(url)); } catch (e) { return Promise.reject(e); } },
    analyzeScreenshot: function (file) { return delay(analyzeImage(file)); },
    getSimulations: function () {
      var st = load(), s = stats(st);
      return delay({ scenarios: S.map(function (x) { return publicScenario(x, st); }), stats: { points: s.points, answered: s.answered, correct: s.correct } });
    },
    submitSimulationAnswer: function (id, optionId) {
      var st = load(), sc = S.filter(function (x) { return x.id === id; })[0];
      if (!sc) return Promise.reject(new B.api.ApiError('Scenario not found.', 404, 'http'));
      var prior = st.answers[id], correct = optionId === sc.answer, awarded = 0;
      if (!prior) { st.answers[id] = { correct: correct, option_id: optionId, at: new Date().toISOString() }; awarded = correct ? sc.points : 0; save(); }
      return delay({ correct: correct, correct_option_id: sc.answer, explanation: sc.why, points_awarded: awarded, already_answered: !!prior });
    },
    getLessons: function () { var st = load(); return delay({ lessons: B.content.lessons.map(function (l) { return { id: l.id, completed: !!st.lessons[l.id] }; }) }); },
    completeLesson: function (id) { var st = load(); if (!st.lessons[id]) { st.lessons[id] = new Date().toISOString(); save(); } return delay({ id: id, completed: true }); },
    getProgress: function () {
      var st = load(), s = stats(st);
      var cats = B.content.categories.map(function (c) {
        var items = S.filter(function (x) { return x.category === c.id; }), ans = items.filter(function (x) { return st.answers[x.id]; }), ok = ans.filter(function (x) { return st.answers[x.id].correct; });
        return { id: c.id, name: c.name, answered: ans.length, total: items.length, accuracy: ans.length ? Math.round((ok.length / ans.length) * 100) : null };
      });
      var trend = st.trendBase.concat([{ label: 'Now', score: s.score }]);
      return delay({ awareness_score: s.score, simulation_accuracy: s.accuracy, simulations_completed: s.answered, lessons_completed: s.lessonsDone, lessons_total: s.lessonsTotal, points: s.points, trend: trend, categories: cats, recommended_lessons: recommendations(st) });
    },
    getHistory: function () { return delay({ items: load().history.map(function (h) { return { id: h.id, type: h.type, summary: h.summary, risk_level: h.risk_level, risk_score: h.risk_score, created_at: h.created_at }; }) }); },
    getHistoryItem: function (id) {
      var h = load().history.filter(function (x) { return x.id === id; })[0];
      if (!h) return Promise.reject(new B.api.ApiError('Item not found.', 404, 'http'));
      if (h.result) return delay(clone(h.result));
      var seedRes = h.type === 'url' ? analyzeLinkQuiet(h.summary) : analyzeTextQuiet(h.summary);
      seedRes.id = h.id; seedRes.created_at = h.created_at; return delay(seedRes);
    }
  };

  // Re-run heuristics for seeded history rows without adding new history entries
  function quiet(fn, arg) { var st = load(), before = st.history.length; var r = fn(arg); if (st.history.length > before) st.history.shift(); return r; }
  function analyzeTextQuiet(t) { return quiet(analyzeText, t); }
  function analyzeLinkQuiet(u) { return quiet(analyzeLink, u); }

  B.demo = {
    isOn: function () { try { return localStorage.getItem(C.DEMO_KEY) === '1'; } catch (e) { return false; } },
    enable: function () {
      try {
        localStorage.removeItem(C.TOKEN_KEY);
        localStorage.setItem(C.DEMO_KEY, '1');
        localStorage.setItem(C.USER_KEY, JSON.stringify(load().user));
      } catch (e) { /* ignore */ }
    },
    disable: function () { try { localStorage.removeItem(C.DEMO_KEY); localStorage.removeItem(STATE_KEY); localStorage.removeItem(C.USER_KEY); } catch (e) { /* ignore */ } state = null; },
    api: api
  };
})();
