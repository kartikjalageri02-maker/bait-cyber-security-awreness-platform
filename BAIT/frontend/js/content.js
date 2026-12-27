/* Static learning content and category metadata.
 * Bundled with the app (and cached by the service worker) so lessons work offline.
 * Completion status is NOT stored here; it comes from the backend (or demo mode). */
(function () {
  'use strict';
  var B = (window.BAIT = window.BAIT || {});

  var categories = [
    { id: 'upi', name: 'UPI Scams', icon: 'smartphone', blurb: 'Collect requests, refund tricks and fake payment screens.', lesson: 'upi-safety' },
    { id: 'bank', name: 'Fake Bank Messages', icon: 'landmark', blurb: 'KYC, blocked-account and card alerts that are not from your bank.', lesson: 'otp-banking' },
    { id: 'phishing-site', name: 'Phishing Websites', icon: 'globe', blurb: 'Look-alike sites built to steal logins and card details.', lesson: 'fraudulent-urls' },
    { id: 'fake-job', name: 'Fake Job Offers', icon: 'briefcase', blurb: 'Offers that ask you to pay before you work.', lesson: 'fake-jobs' },
    { id: 'qr', name: 'QR-Code Scams', icon: 'qr-code', blurb: 'Codes that take money out when you think money is coming in.', lesson: 'upi-safety' },
    { id: 'impersonation', name: 'Impersonation Scams', icon: 'users', blurb: 'Fraudsters posing as officials, relatives or support staff.', lesson: 'social-engineering' },
    { id: 'investment', name: 'Investment Fraud', icon: 'trending-up', blurb: 'Guaranteed returns, fake trading apps and tip groups.', lesson: 'safe-browsing' }
  ];

  var lessons = [
    {
      id: 'phishing-intro', title: 'Introduction to Phishing', icon: 'shield-alert', minutes: 4, level: 'Beginner',
      summary: 'What phishing is, why it works, and the three questions to ask before you click.',
      explanation: [
        'Phishing is when a fraudster pretends to be someone you trust, such as a bank, a delivery company or a government office, to trick you into sharing secrets or sending money.',
        'It works because it targets emotion rather than technology. Fear ("your account will be blocked"), greed ("you have won a prize") and urgency ("act in 10 minutes") push people to act before they think.',
        'Phishing arrives by SMS, email, WhatsApp, phone calls and fake websites. The channel changes; the pattern does not.'
      ],
      example: {
        text: 'Dear customer, your account is suspended due to incomplete KYC. Update now: http://secure-kyc-update.example-login.com',
        note: 'Real banks do not suspend accounts by SMS and never ask you to update KYC through a link in a text message.'
      },
      warnings: ['Urgent deadlines or threats of blocking, arrest or penalties', 'Links that do not match the official website of the sender', 'Requests for OTP, PIN, CVV or passwords', 'Generic greetings such as "Dear customer"', 'Spelling errors, odd formatting or unknown sender numbers'],
      tips: ['Stop. Do not tap links or call numbers inside the message.', 'Open your bank app or type the official website yourself.', 'Ask: Who sent this? What do they want? What happens if I wait?', 'Report phishing to your bank and to cybercrime.gov.in or helpline 1930.']
    },
    {
      id: 'fraudulent-urls', title: 'Identifying Fraudulent URLs', icon: 'link', minutes: 5, level: 'Beginner',
      summary: 'Read a web address from right to left to find the real owner of a site.',
      explanation: [
        'The real owner of a website is the registered domain, the part just before the first single slash and just after the last subdomain dot. In "login.secure.mybank.com.verify-now.xyz", the real domain is verify-now.xyz, not mybank.com.',
        'Fraudsters use look-alike spellings (rnybank for mybank), extra words (mybank-secure), unusual endings (.xyz, .top) and URL shorteners to hide the destination.',
        'A padlock icon only means the connection is encrypted. Scam sites can have one too, so it does not prove a site is genuine.'
      ],
      example: {
        text: 'https://hdfcbank.com.account-verify.top/login',
        note: 'The real domain is account-verify.top. "hdfcbank.com" is only a subdomain used as bait.'
      },
      warnings: ['Brand names placed in a subdomain or in the path', 'Hyphens, numbers or swapped letters in the name', 'IP addresses instead of names (http://192.168.4.7/login)', 'Shortened links (bit.ly, tinyurl) from unknown senders', 'An @ symbol inside the address'],
      tips: ['Read the address right to left from the first single slash.', 'Type the official address or use a saved bookmark for banking.', 'Long-press a link to preview it before opening.', 'When unsure, search for the brand and use the official result.']
    },
    {
      id: 'upi-safety', title: 'UPI Safety', icon: 'smartphone', minutes: 5, level: 'Beginner',
      summary: 'Why you never enter your PIN to receive money, and how collect-request scams work.',
      explanation: [
        'With UPI you enter your PIN only to send money. Receiving money never needs your PIN. Anyone who says otherwise is trying to take money from you.',
        'Common tricks include fake "refund" collect requests, wrong-transfer calls ("please return my money"), QR codes that debit instead of credit, and screen-sharing apps that let a caller watch your PIN.',
        'Treat every unexpected collect request as a demand for money, however friendly the explanation is.'
      ],
      example: {
        text: 'Buyer: "I sent the advance. Scan this QR and enter your UPI PIN to receive it."',
        note: 'A QR code that asks for your PIN is a payment request. Receiving money requires no PIN.'
      },
      warnings: ['Anyone asking you to enter your PIN to receive money', 'Collect requests from people you do not know', 'Callers asking you to install screen-sharing apps', 'Pressure to return an "accidental" transfer immediately', 'Payment screens that look slightly different from your app'],
      tips: ['Decline unknown collect requests and report them in your UPI app.', 'Never share your UPI PIN, even with the bank.', 'Verify the payee name before approving any payment.', 'Set transaction limits and enable app lock on your phone.']
    },
    {
      id: 'otp-banking', title: 'OTP and Banking Security', icon: 'key', minutes: 5, level: 'Beginner',
      summary: 'OTPs, PINs and CVVs are keys. Banks never ask you to read them out.',
      explanation: [
        'A one-time password proves that you are the one authorising an action. If someone else has it, they can act as you. Banks, delivery firms and government offices will never ask for it.',
        'Fraudsters trigger a real OTP (for a login or a payment) and then call or text you with a story so that you read it out. Always read what the OTP message says it is for.',
        'Fake KYC, card-block and reward-points messages are the most common bank scams. Your bank will not do KYC through a link in an SMS.'
      ],
      example: {
        text: 'Your OTP for payment of Rs 49,999 at ShopKart is 482913. Do not share it with anyone.',
        note: 'If you did not start this payment and a caller asks for this code to "cancel" it, it is a scam. Reading it out confirms the payment.'
      },
      warnings: ['Any request for OTP, PIN, CVV or full card number', 'Messages that threaten to block your account or card', 'Callers who already know your name or last four digits and use that to seem genuine', 'Links to "update KYC" or "claim reward points"', 'Requests to install remote-access apps'],
      tips: ['Hang up and call the number printed on your card or on the official website.', 'Read every OTP message fully before acting.', 'Turn on transaction alerts and review them daily.', 'If money was lost, call 1930 within the first hour and inform your bank.']
    },
    {
      id: 'social-engineering', title: 'Social Engineering', icon: 'users', minutes: 6, level: 'Intermediate',
      summary: 'How scammers manipulate trust, authority and urgency, and how to slow them down.',
      explanation: [
        'Social engineering means manipulating people rather than hacking machines. The attacker researches you, builds trust or authority, and then makes a small request that leads to a larger one.',
        'Typical roles include a bank officer, a police or customs official, tech support, a relative in trouble, or a recruiter. Calls that claim "digital arrest" or parcel seizure are intimidation scripts; no agency arrests anyone over video calls.',
        'The defence is a pause. Any real organisation will accept a call-back through its official number.'
      ],
      example: {
        text: '"This is customs. A parcel in your name contains illegal items. Stay on this video call or you will be arrested."',
        note: 'Government agencies do not conduct arrests or demand payment over a video call. Disconnect and verify independently.'
      },
      warnings: ['Authority claims combined with threats', 'Instructions to keep the call secret or stay on the line', 'A request that suddenly moves to a different app', 'Emotional stories involving relatives in trouble', 'Pressure to pay or transfer to a "safe account"'],
      tips: ['Pause and tell a trusted person before acting.', 'Hang up and call back using a number you look up yourself.', 'Do not trust caller ID or profile photos.', 'No genuine authority asks for money to "clear" a case.']
    },
    {
      id: 'fake-jobs', title: 'Fake Job Offers', icon: 'briefcase', minutes: 4, level: 'Beginner',
      summary: 'Real employers do not charge fees. Spot recruitment scams before you pay.',
      explanation: [
        'Fake job offers target people who are actively searching. They arrive by WhatsApp, Telegram or email with high pay for simple tasks such as liking videos or reviewing products.',
        'The scam usually follows a pattern: small early payouts to build trust, then a request for a "deposit", "training fee" or "tax" to unlock larger earnings. The money is never returned.',
        'Check that the company exists, that the recruiter uses an official email domain, and that nobody asks you to pay anything.'
      ],
      example: {
        text: 'Earn Rs 5,000 daily by rating hotels from home. Join our Telegram task group. Registration fee Rs 999, refundable.',
        note: 'A job that asks you to pay is not a job. Early small payouts are bait to make you deposit more.'
      },
      warnings: ['Registration, training or kit fees', 'Very high pay for very easy work', 'Interviews only over chat apps', 'Free email addresses (gmail, yahoo) used as company email', 'Requests for ID documents or bank details before an offer letter'],
      tips: ['Search the company on its official website and careers page.', 'Never pay to get a job.', 'Contact the company through details you find yourself.', 'Share ID documents only after verifying the employer.']
    },
    {
      id: 'safe-browsing', title: 'Safe Browsing', icon: 'globe', minutes: 5, level: 'Beginner',
      summary: 'Everyday habits for safer browsing, downloads, public Wi-Fi and investing online.',
      explanation: [
        'Most online fraud succeeds because of small habits: reusing passwords, installing apps from forwarded links, or acting on a "tip" without checking it.',
        'Use unique passwords with a password manager, switch on two-factor authentication, and install apps only from official stores. Keep your phone and apps updated.',
        'Investment scams promise guaranteed or very high returns, often through trading apps or tip groups. In regulated markets, nobody can guarantee returns.'
      ],
      example: {
        text: 'Join our VIP group: 300% returns in 30 days, guaranteed by our AI trading bot. Deposit through this app link.',
        note: 'Guaranteed returns do not exist. Apps shared through links, not official stores, are a strong warning sign.'
      },
      warnings: ['Guaranteed or unusually high returns', 'Apps installed from links or APK files', 'Pressure to deposit before an offer ends', 'Public Wi-Fi used for banking', 'Reused passwords across accounts'],
      tips: ['Use a password manager and two-factor authentication.', 'Install apps only from the official app store.', 'Check that investment advisers are registered with the regulator (SEBI in India).', 'Avoid banking on public Wi-Fi; use mobile data instead.']
    }
  ];

  B.content = {
    categories: categories,
    lessons: lessons,
    category: function (id) { return categories.filter(function (c) { return c.id === id; })[0] || null; },
    lesson: function (id) { return lessons.filter(function (l) { return l.id === id; })[0] || null; }
  };
})();
