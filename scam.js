// Scam Message Checker: runs fully in the browser. The message is not sent, saved or logged anywhere.
// Transparent rules: each red flag has a weight; the total gives Low, Suspicious or High risk.
(function () {
  'use strict';

  // Official domains: a brand word on any other domain is treated as a look-alike.
  const OFFICIAL = /(^|\.)(pakpost\.gov\.pk|bisp\.gov\.pk|pta\.gov\.pk|nadra\.gov\.pk|fbr\.gov\.pk|nccia\.gov\.pk|psca\.gop\.pk|punjab\.gov\.pk|jazzcash\.com\.pk|easypaisa\.com\.pk|sbp\.org\.pk|tcsexpress\.com|leopardscourier\.com|rta\.ae|dubaipolice\.gov\.ae|adpolice\.gov\.ae|emiratespost\.ae|aramex\.com|absher\.sa|moi\.gov\.sa|cst\.gov\.sa|whatsapp\.com|wa\.me)$/i;
  const BRANDS = /(pakpost|pakistanpost|post|tcs|leopard|courier|parcel|track|bisp|ehsaas|benazir|pta|dirbs|nadra|fbr|nccia|fia|police|challan|psca|safecity|jazzcash|easypaisa|hbl|ubl|mcb|meezan|alfalah|nbp|bank|rta|fine|salik|emiratespost|aramex|absher|moi|gov|secure|verify|update|login|refund|reward)/i;
  const MOBILE = /(?:\+92|0092|\b0)3\d{2}[\s-]?\d{7}\b|(?:\+971|00971|\b0)5\d[\s-]?\d{3}[\s-]?\d{4}\b|(?:\+966|00966|\b0)5\d[\s-]?\d{3}[\s-]?\d{4}\b/g;
  const URL = /\bhttps?:\/\/[^\s<>"']+|\bwww\.[^\s<>"']+|\b[a-z0-9][a-z0-9-]{0,62}(?:\.[a-z0-9-]{1,63})*\.(?:com|net|org|pk|ae|sa|qa|info|xyz|top|site|online|click|link|live|shop|app|icu|cc|ly|me|io|vip|buzz|cfd|sbs|bond|rest|gd|co)\b(?:\/[^\s<>"']*)?/gi;

  // [id, weight, type, regex, plain explanation, options]
  // neg: ignore the match if it is negated ("do not share your OTP", "code kisi ko na batayen").
  const RULES = [
    ['code-ask', 5, 'otp', /(?:share|send|bhej\w*|forward|bata\w*|tell|read\s+out|reply\s+with|provide|give)\W+(?:\S+\W+){0,4}?(?:otp|code|pin|password)|(?:otp|code|pin|password)\W+(?:\S+\W+){0,4}?(?:share|send|bhej\w*|forward|bata\w*|tell|reply|provide|de\s?d[oei]i?n?)\b|(?:کوڈ|پن|او ٹی پی)[^۔.!?]{0,30}(?:بھیج|بتا|شیئر|دیں)/gi,
      'Asks you to send or read out a code, PIN or password. No bank, courier, government office or app ever needs your code.', { neg: true }],
    ['wa-code', 4, 'whatsapp', /whatsapp\s+(?:verification\s+)?code|(?:6|six)[\s-]?digit|galti\s+se|ghalti\s+se|by\s+mistake|mistakenly\s+sent|wrong\s+number/gi,
      'Typical WhatsApp takeover wording: a "6-digit code sent by mistake". Whoever gets that code takes over your WhatsApp.', { notNear: /paise|paisay|pese|raqam|rupay|rupees|money|amount|transfer|easy\s?paisa|jazz\s?cash|balance|پیسے|رقم/i }],
    ['card', 4, 'bank', /card\s+(?:number|details|no\b)|cvv|cvc|expiry\s+date|atm\s+pin|\bpin\s+code|internet\s+banking\s+password|online\s+banking\s+(?:password|login)/gi,
      'Asks for card details, a PIN or a banking password. Your bank already has these and will never ask for them.', { neg: true }],
    ['id', 2, 'id', /\bcnic\b|shanakhti|id\s+card\s+(?:number|photo|copy|picture)|emirates\s+id|iqama|national\s+id|شناختی/gi,
      'Asks about your CNIC, Emirates ID or Iqama. Scammers use ID copies to open SIMs, wallets and loans in your name.'],
    ['newacct', 4, 'invoice', /new\s+(?:bank\s+)?account|account\s+(?:has\s+|have\s+)?(?:been\s+)?changed|changed\s+(?:our\s+)?(?:bank\s+)?(?:account|details)|updated\s+(?:bank\s+)?(?:details|account)|naya\s+account|naye\s+account|account\s+badal|different\s+account/gi,
      'Says the bank account has changed. This is the most common fake-invoice trick: call the sender on a number you already have before paying.'],
    ['fee', 3, 'payment', /(?:processing|registration|delivery|customs|clearance|release|service|verification|activation|handling|small)\s+(?:fee|charges?|duty)|fee\s+(?:jama|pay|ada|bhej\w*)|advance\s+(?:payment|fee)|security\s+deposit|pay\s+(?:now|today|immediately)|raqam\s+(?:jama|bhej\w*)|ادا\s?کریں|فیس/gi,
      'Asks you to pay a fee or pay right now. A real prize, parcel or refund never needs a fee paid through a link or a mobile wallet.'],
    ['wallet', 2, 'payment', /jazz\s?cash|easy\s?paisa|sada\s?pay|naya\s?pay|gift\s?cards?|itunes\s+cards?|google\s+play\s+cards?|bitcoin|usdt|crypto\s+wallet/gi,
      'Mentions a mobile wallet, gift cards or crypto. Fraudsters prefer these because money moves fast and is hard to recover.'],
    ['prize', 3, 'prize', /congratulations|congrats|you\s+(?:have\s+)?won|winner|lucky\s+draw|lottery|jackpot|inaam|\binam\b|prize|cash\s+reward|aap\s+ka\s+number\s+nikla|انعام|قرعہ|مبارک\s?ہو/gi,
      'Says you won something. You cannot win a draw you never entered.'],
    ['aid', 2, 'aid', /\bbisp\b|benazir|ehsaas|ehsas|kafalat|8171|احساس|بینظیر/gi,
      'Uses the name of BISP or Ehsaas. Genuine BISP messages come only from 8171, never from a mobile number or WhatsApp.'],
    ['urgent', 2, 'urgent', /urgent(?:ly)?|immediately|\bforan\b|\bfauran\b|\bturant\b|within\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)|\d+\s*(?:ghante|ghanton|hours?)\s+(?:mein|me|main|ke\s+andar)|today\s+only|last\s+chance|final\s+(?:notice|warning|reminder)|expires?\s+(?:today|in|soon)|فوری|فوراً|فورا/gi,
      'Creates time pressure. Scammers rush you so you act before you think or ask someone.'],
    ['threat', 2, 'threat', /\bblock(?:ed)?\b|band\s+(?:ho|kar)\w*|suspend(?:ed)?|deactivat\w*|blacklist\w*|legal\s+action|arrest|warrant|\bfir\b|case\s+(?:has\s+been\s+)?(?:darj|registered|register)|black\s+points|jurmana|double\s+(?:fine|charges)|بند|معطل|بلاک/gi,
      'Threatens a block, arrest, case or extra fine. Real organisations do not threaten you by SMS or WhatsApp to make you click or pay.'],
    ['bank', 1, 'bank', /\bbank\b|\bhbl\b|\bubl\b|\bmcb\b|meezan|alfalah|\bnbp\b|askari|faysal|state\s+bank|\bsbp\b|بینک/gi,
      'Claims to be from a bank. Check by calling the number printed on the back of your card, never a number in the message.'],
    ['pta', 2, 'pta', /\bpta\b|dirbs|sim\s+(?:will\s+be\s+)?(?:block|band|bandh)|imei\s+(?:block|band)|biometric\s+(?:verification|re-?verification)/gi,
      'Claims to be from PTA or about your SIM or phone being blocked. PTA does not block SIMs over a message or chat.'],
    ['police', 2, 'police', /\bfia\b|nccia|cyber\s?crime|police|thana|\bcourt\b|summons|ایف\s?آئی\s?اے|پولیس/gi,
      'Claims to be from the police, FIA or NCCIA. Law enforcement does not settle cases by WhatsApp or ask for money by mobile wallet.'],
    ['courier', 1, 'courier', /parcel|package|courier|shipment|consignment|tracking|redeliver\w*|address\s+(?:is\s+)?(?:incomplete|incorrect|wrong|invalid)|(?:on\s+)?hold\s+at\s+(?:the\s+)?(?:warehouse|customs)|پارسل/gi,
      'Mentions a parcel or delivery. Couriers do not ask for fees or card details through an SMS link.'],
    ['fine', 2, 'fine', /e-?challan|challan|traffic\s+fine|unpaid\s+fine|\bpsca\b|safe\s+city|چالان/gi,
      'Mentions a traffic fine or e-challan. Official e-challan SMS messages contain no payment links; check fines only on the official website or app.'],
    ['gulf', 2, 'gulf', /\brta\b|salik|dubai\s+police|abu\s+dhabi\s+police|emirates\s+post|aramex|absher|tawakkalna|ministry\s+of\s+interior|saudi\s+post|qatar\s+post|metrash|\baed\b|\bsar\b|\bqar\b|dirhams?|riyals?/gi,
      'Uses a Gulf government or delivery name (RTA, Emirates Post, Absher and similar). Open the official app or website yourself instead of tapping a link.'],
    ['boss', 2, 'boss', /\bceo\b|managing\s+director|\bboss\b|in\s+a\s+meeting|can'?t\s+talk|cannot\s+talk|don'?t\s+call|do\s+not\s+call\s+me|new\s+number|naya\s+number/gi,
      'Claims to be your boss or says they cannot talk. Call them back on the number you already have before doing anything.'],
    ['secret', 3, 'secret', /don'?t\s+tell\s+(?:anyone|anybody)|do\s+not\s+tell\s+(?:anyone|anybody)|keep\s+(?:this|it)\s+(?:confidential|secret|between\s+us|quiet)|between\s+us|kisi\s+ko\s+(?:mat|na|nahi)\s+bata\w*|raaz\s+(?:rakh|mein)|کسی\s+کو\s+(?:نہ|مت)\s+بتا/gi,
      'Asks you to keep it secret. Secrecy stops you from checking with someone who would spot the scam.', { notNear: /otp|code|pin|password|کوڈ/i }],
    ['job', 3, 'job', /work\s+from\s+home|ghar\s+(?:baithe|bethe|baith\s+kar)|part[\s-]?time\s+job|online\s+job|daily\s+(?:earning|income)|earn\s+(?:rs\.?|pkr|aed|sar|\$)?\s?\d|per\s+day\s+(?:earn|income)|like\s+(?:and|&)\s+(?:earn|subscribe)|youtube\s+(?:videos?\s+)?like|telegram\s+(?:group|channel)|\bt\.me\/|گھر\s+بیٹھے/gi,
      'Promises easy money: paid likes, tasks or a Telegram group. Real jobs do not pay for likes or charge you to join.'],
    ['wrong-transfer', 4, 'reversal', /(?:galti|ghalti|ghalati|by\s+mistake|mistakenly|wrongly|accidentally|غلطی)[\s\S]{0,50}?(?:paise|paisay|pese|raqam|rupay|rupees|money|amount|transfer\w*|easy\s?paisa|jazz\s?cash|balance|پیسے|رقم)|(?:paise|paisay|pese|raqam|money|amount|پیسے|رقم)[\s\S]{0,50}?(?:galti|ghalti|by\s+mistake|mistakenly|wrongly|غلطی)|screenshot\s+(?:dekh|check|bhej)\w*/gi,
      'Says money reached you "by mistake" and asks for it back. Fake transfer SMS and screenshots are used to trick people into sending their own money.'],
    ['safe-acct', 4, 'safeacct', /safe\s+account|secure\s+account|(?:move|transfer|shift)\s+(?:your\s+)?(?:money|funds|balance)\s+(?:to|into)|head\s+office\s+se|helpline\s+se\s+(?:call|bol)\w*|fraud\s+department|calling\s+from\s+(?:the\s+|your\s+)?(?:bank|head\s+office|helpline)|محفوظ\s+اکاؤنٹ/gi,
      'Asks you to move money to a "safe account" or claims to call from a bank helpline or head office. Banks never ask you to move your money to protect it.'],
    ['remote-app', 4, 'remote', /(?:install|download|open|run|chala\w*|laga\w*|khol\w*|daal\w*)\W+(?:\S+\W+){0,3}?(?:any\s?desk|team\s?viewer|quick\s?support|rust\s?desk|airdroid)|(?:any\s?desk|team\s?viewer|quick\s?support|rust\s?desk|airdroid)\W+(?:\S+\W+){0,3}?(?:install|download|id\b|code|number|address|bhej\w*|bata\w*)|screen\s+share\s+kar\w*|share\s+your\s+screen|give\s+(?:us\s+)?remote\s+access/gi,
      'Asks you to install a remote-access or screen-sharing app. With it, the caller can see your codes and move your money.'],
    ['family-money', 3, 'family', /\b(?:ammi|ammy|amma|abbu|abba|bhai|bhaiya|baji|behen|mom|dad|mama|papa|khala|phuppo|chachu)\b[\s\S]{0,80}?(?:paise|paisay|pese|raqam|money|rupay|rs\.?\s?[\d,]+)[\s\S]{0,30}?(?:bhej\s?d[oe]\b|bhejo|bhej\s+dein|chahiye|send\s+(?:me|it)|transfer\s+kar\s+d[oe])|(?:mera|ye\s+mera|this\s+is\s+my)\s+(?:naya|new)\s+number|kal\s+wapi?s\s+(?:kar|de)\s+d(?:unga|ungi|oon\w*)|return\s+it\s+tomorrow|یہ\s+میرا\s+نیا\s+نمبر/gi,
      'A "family member" on a new number asks for money. Hacked or fake family accounts are a common trick.'],
    ['family-emergency', 4, 'emergency', /\b(?:beta|beti|bhai|son|daughter|brother|husband|shohar|بیٹا|بیٹی|بھائی)[\s\S]{0,60}?(?:arrest\w*|pakar\s?li\w*|pakar\s?liya|pakr\w*|giraftar|thane\s+mein|thana|custody|kidnap\w*|aghwa|hamare\s+paas|پکڑ|تھان|اغوا|گرفتار)|\b(?:beta|beti|bhai|son|daughter|brother|husband|shohar)[\s\S]{0,60}?(?:accident|hadsa|hospital|حادث)[\s\S]{0,60}?(?:paise|raqam|money|bhej\w*|send|transfer|پیسے)|chai\s+pani|phone\s+band\s+mat|don'?t\s+hang\s+up|ghar\s+walo[n]?\s+ko\s+mat\s+bata\w*|گھر\s+والوں\s+کو\s+(?:مت|نہ)\s+بتا/gi,
      'Says a relative is arrested, kidnapped or in an accident and money is needed now. Hang up and call the relative yourself; these calls often use a cloned voice.'],
    ['loan', 3, 'loan', /bila\s+sood|interest[\s-]free\s+loan|instant\s+loan|loan\s+(?:approve\w*|manzoor|sanctioned|without)|\bqarz(?:a|e)?\b|loan\s+app|بلا\s+سود|قرض/gi,
      'Offers an easy or interest-free loan. Loans that ask for a fee first, or come through unknown apps, are a common scam.'],
    ['apk', 4, 'apk', /\b[\w-]+\.apk\b|\bapk\b\s+(?:download|install)|download\s+(?:the\s+|this\s+)?apk/gi,
      'Asks you to install an app from an .apk file or link. Apps from outside the official stores can read your SMS codes and empty your accounts.'],
    ['invest', 4, 'invest', /pakka\s+(?:munafa|profit)|rozana\s+(?:profit|munafa)|daily\s+profit|guaranteed\s+(?:profit|returns?|income)|paisa\s+double|paise\s+double|double\s+(?:your\s+)?(?:money|investment)|investment\s+plan|stock\s+group|trading\s+(?:app|group|platform)|(?:vip|forex|crypto)\s+signals?|referral\s+bonus|یقینی\s+منافع|روزانہ\s+منافع|سرمایہ\s+کاری/gi,
      'Promises guaranteed or daily profit, or invites you to a trading or stock group. No real investment can guarantee profit.'],
    ['visa-job', 4, 'visa', /visa\s+(?:available|lag\w*|fee|processing|guaranteed|confirm\w*)|work\s+visa|visit\s+visa\s+(?:pe|par|on)\s+(?:kaam|work)|protector\s+fee|passport\s+(?:jama|bhej\w*|send|submit|copy)|(?:job|naukri)\s+(?:pakki|confirmed|guaranteed)|no\s+interview|interview\s+ki\s+zaroo?rat\s+nahi|bahar\s+(?:ki\s+)?naukri|abroad\s+job|ویزا|پاسپورٹ/gi,
      'Offers an overseas job or visa against a fee. Fake visa agents take the fee and the passport and disappear.'],
    ['scheme', 4, 'scheme', /(?:muft|free)\s+(?:laptop|solar|tablet|bike|ration)|laptop\s+scheme|solar\s+(?:scheme|panel\s+scheme)|eidi\s+scheme|scheme\s+(?:registration|mein\s+(?:naam|registration))|share\s+(?:with|in)\s+\d+\s+(?:groups|friends)|\d+\s+groups?\s+(?:mein|me)\s+share|tax\s+refund|fbr\s+refund|nadra\s+agent|مفت\s+لیپ\s?ٹاپ|سولر\s+اسکیم|عیدی/gi,
      'Advertises a free government scheme, refund or NADRA agent. Fake scheme pages collect CNIC and wallet numbers for fraud.'],
    ['shop', 2, 'shop', /cod\s+(?:nahi|not\s+available|na\b)|no\s+(?:cash\s+on\s+delivery|cod)\b|cash\s+on\s+delivery\s+(?:nahi|not)|pehle\s+advance|advance\s+(?:bhej\w*|payment\s+first)|full\s+payment\s+(?:first|pehle)|کیش\s+آن\s+ڈیلیوری\s+نہیں/gi,
      'An online seller wants full payment in advance and refuses cash on delivery. Fake shops take the money and vanish.'],
    ['sextortion', 6, 'sextortion', /(?:your|aap\s+ki|teri|tumhari)\s+(?:private\s+|nangi\s+|gandi\s+)?(?:video|videos|pictures?|photos?|pics?|tasveer\w*)[\s\S]{0,60}?(?:viral|leak|family|contacts|ghar\s+walo|send\s+to|bhej\s+d(?:unga|oon)|post)|viral\s+kar\s+d(?:unga|ungi|enge|oon)|make\s+it\s+viral|i\s+have\s+your\s+(?:video|pictures?|photos?)|(?:video|tasveer)\s+mere\s+paas|وائرل\s+کر\s+دوں\s+گا|ویڈیو\s+میرے\s+پاس/gi,
      'Threatens to share private videos or photos unless you pay. This is blackmail (sextortion); paying only brings more demands.'],
    ['mule-bet', 4, 'mule', /account\s+(?:kiraye|kiraya|rent)|rent\s+(?:your\s+)?(?:bank\s+)?(?:account|wallet|sim)|(?:account|wallet|sim)\s+(?:use\s+karne\s+d\w*|for\s+rent)|use\s+your\s+(?:account|wallet|sim)|commission\s+(?:milega|for\s+using)|betting\s+app|online\s+(?:casino|betting|jua|gambling)|deposit\s+(?:karein|kar\w*|to)\s+(?:aur\s+)?(?:jeet|win|play|khel)\w*|بیٹنگ|جوا/gi,
      'Asks to use your bank account, wallet or SIM for a commission, or pushes a betting app. Your account becomes a money-mule account and the case is filed against you.'],
    ['template', 1, 'template', /dear\s+(?:customer|user|valued|client|sir\/madam|account\s+holder)|valued\s+customer|respected\s+(?:customer|user)|kindly\s+(?:click|verify|update|pay)|!!+/gi,
      'Generic "Dear customer" or "kindly click" template wording. Real companies usually use your name and do not push you to click.']
  ];

  const NEG_BEFORE = /(?:\bdo\s+not|\bdon'?t|\bnever|\bnot|\bkabhi\s+bhi|\bkabhi|نہ|مت|ہرگز)\W*(?:\S+\W+){0,1}$/i;
  const NEG_INSIDE = /\b(?:na|mat|nahi|nahin|not|never|don'?t)\b|نہ|مت/i;
  const NEG_AFTER = /^\W*(?:\S+\W+){0,2}?(?:na|mat|nahi|nahin|نہ|مت)\b/i;

  function host(u) {
    const m = u.replace(/^https?:\/\//i, '').replace(/^www\./i, '').match(/^[^\/:?#\s]+/);
    return m ? m[0].toLowerCase().replace(/[.,;)]+$/, '') : '';
  }

  // Returns { score, level, flags (id, w, type, say, hits as start/end pairs), types (a Set), spans (start/end pairs) }
  function analyse(text) {
    const t = String(text || '');
    const flags = [];
    const add = (id, w, type, say, hits) => { if (hits.length) flags.push({ id, w, type, say, hits }); };

    RULES.forEach(([id, w, type, re, say, opt]) => {
      const hits = [];
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(t))) {
        if (!m[0]) { re.lastIndex++; continue; }
        const s = m.index, e = s + m[0].length;
        if (opt && opt.neg && (NEG_BEFORE.test(t.slice(Math.max(0, s - 25), s)) || NEG_INSIDE.test(m[0]) || NEG_AFTER.test(t.slice(e, e + 20)))) continue;
        if (opt && opt.notNear && opt.notNear.test(t.slice(Math.max(0, s - 40), e + 40))) continue;
        hits.push([s, e]);
      }
      add(id, w, type, say, hits);
    });

    // Links
    const links = [], short = [], ip = [], risky = [], look = [], plain = [];
    URL.lastIndex = 0;
    let m;
    while ((m = URL.exec(t))) {
      const u = m[0].replace(/[.,;)]+$/, '');
      const s = m.index, e = s + u.length, h = host(u);
      if (!h || /^\d+(\.\d+)?$/.test(h)) continue;
      if (/^(?:e\.g|i\.e|etc)$/i.test(h)) continue;
      links.push([s, e]);
      if (/^(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|is\.gd|rb\.gy|tiny\.cc|shorturl\.at|rebrand\.ly|s\.id|t\.ly|ow\.ly|bit\.do|t\.me)$/.test(h)) short.push([s, e]);
      else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) ip.push([s, e]);
      else if (OFFICIAL.test(h)) continue;
      else {
        if (/\.(?:xyz|top|icu|click|link|live|buzz|vip|cc|online|site|shop|info|cfd|sbs|rest|bond|gd)$/.test(h)) risky.push([s, e]);
        if (BRANDS.test(h.split('.').slice(0, -1).join('.'))) look.push([s, e]);
      }
      if (/^http:\/\//i.test(u)) plain.push([s, e]);
    }
    add('link', 1, 'link', 'Contains a link. Never open a link in an unexpected message; type the official address yourself.', links);
    add('short', 3, 'link', 'Uses a short or hidden link that hides where it really goes.', short);
    add('ip', 4, 'link', 'The link is a bare number address (IP), which real companies do not use.', ip);
    add('risky', 3, 'link', 'The link ends in a cheap domain ending (.xyz, .top, .info, .click and similar) that scammers use a lot.', risky);
    add('look', 4, 'link', 'The link copies the name of a bank, courier or government office but is not their official website (a look-alike).', look);
    add('http', 1, 'link', 'The link is not secure (http, not https).', plain);

    // Mobile numbers only matter when the sender claims to be an organisation.
    const nums = [];
    MOBILE.lastIndex = 0;
    while ((m = MOBILE.exec(t))) nums.push([m.index, m.index + m[0].length]);
    const types = new Set(flags.map(f => f.type));
    const official = ['bank', 'aid', 'pta', 'police', 'courier', 'fine', 'gulf'].some(x => types.has(x));
    if (official) add('mobile', 2, 'payment', 'An "official" message asks you to contact or pay a personal mobile number. Real organisations use official numbers.', nums);
    else if (nums.length && (types.has('prize') || types.has('payment') || types.has('job'))) add('mobile', 1, 'payment', 'Asks you to contact or pay a personal mobile number.', nums);

    let score = flags.reduce((a, f) => a + f.w, 0);
    const has = id => flags.some(f => f.id === id);
    const pressure = ['urgent', 'threat', 'prize', 'payment', 'aid', 'bank', 'pta', 'police', 'courier', 'fine', 'gulf', 'job', 'reversal', 'safeacct', 'family', 'emergency', 'loan', 'invest', 'visa', 'scheme', 'shop', 'mule'].some(x => flags.some(f => f.type === x));
    if (has('link') && pressure) {
      score += 2;
      flags.push({ id: 'combo', w: 2, type: 'link', say: 'A link combined with pressure, a prize or an official-sounding name: the classic phishing pattern.', hits: [] });
    }
    // Only weak hints (a bank or courier name, a template greeting): keep it low.
    const level = score >= 6 ? 'high' : score >= 3 ? 'suspicious' : 'low';
    flags.sort((a, b) => b.w - a.w);
    const spans = [];
    flags.forEach(f => f.hits.forEach(h => spans.push(h)));
    return { score, level, flags, types: new Set(flags.map(f => f.type)), spans };
  }

  const ADVICE = {
    otp: ['Do not send the code to anyone, not even someone who says they are from your bank, a courier or your family.', 'https://farsec.com.pk/guides/whatsapp-account-hacked-business-pakistan/', 'How code scams take over accounts'],
    whatsapp: ['Never share a WhatsApp code. Turn on two-step verification now: WhatsApp, Settings, Account, Two-step verification.', 'https://farsec.com.pk/guides/whatsapp-account-hacked-business-pakistan/', 'WhatsApp account hacked? What to do'],
    bank: ['Do not call any number in the message. Call your bank on the number printed on the back of your card. If you already shared a PIN or code, call the bank right now and ask them to block the card or account.', '', ''],
    id: ['Do not send a CNIC, Emirates ID or Iqama photo or number to an unknown sender.', '', ''],
    invoice: ['Do not pay. Call the supplier on a number you already have (not the one in this message) and confirm the account details first.', 'https://farsec.com.pk/guides/invoice-fraud-new-bank-account-pakistan/', 'Fake invoices and "new bank account" emails'],
    payment: ['Do not send money, gift cards or wallet transfers to release a prize, parcel, job or refund.', '', ''],
    prize: ['Ignore prize and lucky-draw messages. A real prize never asks for a fee.', '', ''],
    aid: ['BISP messages come only from 8171. Check your status only through official BISP channels or the BISP helpline 0800-26477.', '', ''],
    police: ['Police, FIA and NCCIA do not settle cases over WhatsApp. If worried, call the NCCIA cybercrime helpline 1799 yourself.', '', ''],
    pta: ['PTA does not block SIMs or phones through a chat or a link. Ignore the message and do not share any code.', '', ''],
    courier: ['Track the parcel only in the courier\'s own app or website that you open yourself, or call the number on your receipt.', '', ''],
    fine: ['Check fines only on the official traffic authority website or app that you open yourself, never through an SMS link.', '', ''],
    gulf: ['Open the official app or website yourself (for example RTA, Absher). In the UAE you can report to Dubai Police eCrime (ecrime.ae) or Abu Dhabi Police\'s Aman service (8002626); in Saudi Arabia, forward scam SMS to 330330.', '', ''],
    boss: ['Call your boss on the number you already have. Urgent secret payments and gift cards are a classic CEO-fraud sign.', 'https://farsec.com.pk/guides/deepfake-ceo-fraud-protection/', 'Deepfake and CEO fraud'],
    job: ['Do not pay to join, and do not join "task" or "investment" groups. Real employers do not pay for likes.', '', ''],
    reversal: ['Do not trust an SMS or a screenshot. Open your own bank or wallet app and check the balance. Send nothing back: if money really arrived, tell your bank and let it reverse the transfer. (Roman Urdu: Kuch wapis na bhejein, bank ko batayen.)', '', ''],
    safeacct: ['No bank ever asks you to move money to a "safe account". Hang up and call the number on the back of your card yourself. (Roman Urdu: Call kaat dein, card ke peeche wala number khud milayen.)', '', ''],
    remote: ['Never install AnyDesk, TeamViewer or any screen-sharing app because someone asked. If you already did, uninstall it, turn off the internet and call your bank at once.', 'https://farsec.com.pk/under-attack.html', 'Already clicked? First steps'],
    family: ['Before sending money, call the person on their old number or check with family. (Roman Urdu: Paise bhejne se pehle purane number par call karein.)', 'https://farsec.com.pk/guides/whatsapp-account-hacked-business-pakistan/', 'WhatsApp account hacked? What to do'],
    emergency: ['Hang up and call your relative yourself, then other family members. Do not send "chai pani" or any money over the phone. Agree a family secret word for emergencies. (Roman Urdu: Call kaat kar rishtedar ko khud call karein.)', '', ''],
    loan: ['A loan that needs a fee first is a scam sign. Borrow only from SECP-licensed lenders and apps from the official Play Store or App Store.', '', ''],
    apk: ['Do not install an app from an .apk file or link. Install apps only from the official Play Store or App Store. If you installed one, uninstall it and call your bank.', '', ''],
    invest: ['"Guaranteed profit" is a scam sign. Deal only with SECP-licensed brokers and check them yourself on the SECP, PSX or PMEX lists.', '', ''],
    visa: ['Use only a licensed Overseas Employment Promoter and check its licence with the Bureau of Emigration. Never pay visa fees into a personal account or wallet, and never hand your original passport to a stranger.', '', ''],
    scheme: ['Government websites end in .gov.pk or .gop.pk: check any free scheme on the official website yourself. NADRA has no agents. Never send your CNIC and wallet number to register for a scheme.', '', ''],
    shop: ['Do not pay an advance to an unknown page. Use cash on delivery or a secure payment method, check reviews and keep screenshots.', '', ''],
    sextortion: ['This is not your fault. Do not pay: paying only brings more demands. Stop replying, keep screenshots as evidence and report it to the NCCIA cybercrime helpline 1799 straight away.', '', ''],
    mule: ['Never let anyone use your bank account, wallet or SIM, even for a commission: the case is filed against you. Online betting apps are illegal in Pakistan.', '', ''],
    link: ['Do not tap the link. If you already entered a password or card details, change the password and call your bank at once.', 'https://farsec.com.pk/under-attack.html', 'Already clicked? First steps']
  };
  const ORDER = ['sextortion', 'emergency', 'reversal', 'safeacct', 'remote', 'otp', 'whatsapp', 'invoice', 'bank', 'family', 'boss', 'mule', 'apk', 'loan', 'invest', 'visa', 'scheme', 'shop', 'link', 'payment', 'aid', 'police', 'pta', 'fine', 'gulf', 'courier', 'job', 'prize', 'id'];

  function advice(types) {
    return ORDER.filter(t => types.has(t)).slice(0, 4).map(t => ADVICE[t]);
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { analyse, advice };
    return;
  }
  if (typeof document === 'undefined') return;

  const form = document.getElementById('scam-form');
  if (!form) return;
  const box = document.getElementById('scam-text');
  const out = document.getElementById('scam-result');

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text) e.textContent = text;
    return e;
  }

  function highlighted(text, spans) {
    const merged = [];
    spans.slice().sort((a, b) => a[0] - b[0]).forEach(([s, e]) => {
      const last = merged[merged.length - 1];
      if (last && s <= last[1]) last[1] = Math.max(last[1], e);
      else merged.push([s, e]);
    });
    const p = el('p', 'scam-msg');
    p.style.cssText = 'white-space:pre-wrap;word-break:break-word;background:#f8fafc;border:1px solid var(--line);border-radius:12px;padding:0.9rem 1rem;color:#334155';
    let at = 0;
    merged.forEach(([s, e]) => {
      if (s > at) p.appendChild(document.createTextNode(text.slice(at, s)));
      const mk = el('mark', '', text.slice(s, e));
      mk.style.cssText = 'background:#fde68a;color:#7c2d12;border-radius:4px;padding:0 2px';
      p.appendChild(mk);
      at = e;
    });
    if (at < text.length) p.appendChild(document.createTextNode(text.slice(at)));
    return p;
  }

  function show(text) {
    out.textContent = '';
    if (text.trim().length < 8) {
      const p = el('p', 'form-status', 'Please paste the full message first.');
      p.dataset.kind = 'error';
      out.appendChild(p);
      out.focus();
      return;
    }
    const r = analyse(text);
    const label = { high: 'High risk', suspicious: 'Suspicious', low: 'Low risk' }[r.level];
    const grade = { high: 'F', suspicious: 'C', low: 'A' }[r.level];
    const verdict = {
      high: 'This message has several classic scam signs. Do not click, pay, reply or share any code.',
      suspicious: 'Some warning signs. Do not act on it until you have checked with the sender on a number you already trust.',
      low: r.flags.length ? 'Only weak warning signs found. Still check before you click, pay or share anything.' : 'No common scam signs found. Stay careful: new tricks appear every week.'
    }[r.level];

    const head = el('div', 'score-head');
    const g = el('div', 'grade grade-' + grade, r.level === 'high' ? '!' : r.level === 'suspicious' ? '?' : '✓');
    g.setAttribute('aria-hidden', 'true');
    head.appendChild(g);
    const t = el('div');
    t.append(el('h3', '', label), el('p', '', verdict));
    head.appendChild(t);
    out.appendChild(head);

    if (r.spans.length) {
      out.appendChild(el('p', 'check-group', 'Your message, with the warning signs marked'));
      out.appendChild(highlighted(text, r.spans));
    }

    if (r.flags.length) {
      out.appendChild(el('p', 'check-group', 'Red flags found (' + r.flags.length + ')'));
      const list = el('ul', 'check-list');
      r.flags.forEach((f, i) => {
        const li = el('li', 'check-item ' + (f.w >= 3 ? 'st-fail' : 'st-warn'));
        const dot = el('span', 'check-dot', String(i + 1));
        dot.setAttribute('aria-hidden', 'true');
        const body = el('div');
        const quote = f.hits.length ? f.hits.slice(0, 3).map(([s, e]) => '"' + text.slice(s, e) + '"').join(', ') : '';
        body.appendChild(el('strong', '', f.say));
        if (quote) body.appendChild(el('p', '', 'Found: ' + quote));
        li.append(dot, body);
        list.appendChild(li);
      });
      out.appendChild(list);
    }

    out.appendChild(el('p', 'check-group', 'What to do now'));
    const steps = el('ul', 'check-list');
    const items = advice(r.types);
    if (r.level !== 'low' || items.length) {
      items.forEach(([txt, link, linkText]) => {
        const li = el('li', 'check-item st-pass');
        const dot = el('span', 'check-dot', '→');
        dot.setAttribute('aria-hidden', 'true');
        const body = el('div');
        body.appendChild(el('p', '', txt));
        if (link) {
          const a = el('a', '', linkText);
          a.href = link;
          const p = el('p', 'fix');
          p.appendChild(a);
          body.appendChild(p);
        }
        li.append(dot, body);
        steps.appendChild(li);
      });
    }
    const rep = el('li', 'check-item st-pass');
    const rd = el('span', 'check-dot', '!');
    rd.setAttribute('aria-hidden', 'true');
    const rb = el('div');
    rb.appendChild(el('p', '', 'Report it. In Pakistan: the NCCIA cybercrime helpline 1799 or nccia.gov.pk; scam calls and SMS to PTA on 0800-55055 or complaint.pta.gov.pk; and your bank straight away if money or card details were involved. Then block the sender and delete the message.'));
    rep.append(rd, rb);
    steps.appendChild(rep);
    out.appendChild(steps);

    const note = el('p', 'note', 'A tool can miss new tricks. When in doubt, don\'t act: verify by phone on a number you already trust. Your message was checked inside your browser and was not sent anywhere.');
    out.appendChild(note);
    out.focus();
  }

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    show(box.value);
  });

  document.querySelectorAll('[data-example]').forEach(btn => {
    btn.addEventListener('click', () => {
      const src = document.getElementById(btn.getAttribute('data-example'));
      if (!src) return;
      box.value = src.textContent.trim();
      show(box.value);
    });
  });

  const clear = document.getElementById('scam-clear');
  if (clear) clear.addEventListener('click', () => { box.value = ''; out.textContent = ''; box.focus(); });
})();
