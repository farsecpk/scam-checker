// Run: node test.js  (checks the rules in scam.js)
const { analyse, advice } = require('./scam.js');
const cases = [
  // [message, expected type that must be present, min level, type that must NOT be present]
  ['Assalam o alaikum, maine galti se aap ke account mein 5000 paise bhej diye, meharbani kar ke wapis bhej dein, screenshot dekh lein', 'reversal', 'suspicious', 'whatsapp'],
  ['Hi, I sent a 6 digit code to your number by mistake, please send it to me', 'whatsapp', 'suspicious', null],
  ['This is HBL head office se bol raha hun, aap ka account band ho jayega, paise safe account mein daal dein', 'safeacct', 'high', null],
  ['Please install AnyDesk so our support team can fix your wallet', 'remote', 'suspicious', null],
  ['Ammi ye mera naya number hai, urgent 20000 paise bhej do kal wapis kar dunga', 'family', 'high', null],
  ['Aap ka beta thane mein hai, chai pani de dein warna case darj hoga, ghar walon ko mat batana', 'emergency', 'high', null],
  ['Bila sood qarza foran, loan approve ho gaya hai pehle processing fee jama karwayen', 'loan', 'high', null],
  ['Download our loan app now: cashfast.apk', 'apk', 'high', null],
  ['Join our VIP stock group, pakka munafa, daily profit 5%, referral bonus', 'invest', 'suspicious', null],
  ['Dubai work visa available, interview ki zarurat nahi, passport jama karwa dein, fee Easypaisa pe bhej dein', 'visa', 'high', null],
  ['Muft laptop scheme registration shuru, CNIC aur wallet number dein, 10 groups mein share karein', 'scheme', 'high', null],
  ['Original shoes 2500 only, COD nahi hai, pehle advance bhejein JazzCash pe', 'shop', 'suspicious', null],
  ['Aap ki video mere paas hai, 50000 bhejo warna viral kar dunga aur ghar walon ko bhej dunga', 'sextortion', 'high', null],
  ['Apna JazzCash account use karne dein, commission milega, online betting app ke liye', 'mule', 'high', null],
];
const okLow = ['Kal shaam 7 baje meeting hai, office aa jana. Shukriya', 'Bhai kal cricket khelne chalein ge?', 'Your OTP is 123456. Do not share this code with anyone.', 'Beta hospital se wapis aa gaya, shukar hai', 'Ammi main ghar aa raha hun, kuch lana hai? paise bhej doon?', 'Bhai ka phone kharab ho gaya hai, kal theek karwa lega', 'Team viewer license renewal invoice attached for IT dept', 'Abu Dhabi flight kal hai'];
const order = { low: 0, suspicious: 1, high: 2 };
let fail = 0;
for (const [msg, type, lvl, notType] of cases) {
  const r = analyse(msg); const adv = advice(r.types).map(a => a[0].slice(0, 40));
  const good = r.types.has(type) && order[r.level] >= order[lvl] && (!notType || !r.types.has(notType));
  if (!good) fail++;
  console.log((good ? 'PASS ' : 'FAIL ') + type.padEnd(10) + r.level.padEnd(11) + 'score ' + r.score + '  types=' + [...r.types].join(',') + (good ? '' : '  advice=' + JSON.stringify(adv)));
}
for (const msg of okLow) { const r = analyse(msg); const good = r.level === 'low'; if (!good) fail++; console.log((good ? 'PASS ' : 'FAIL ') + 'clean     ' + r.level.padEnd(11) + 'score ' + r.score + ' types=' + [...r.types].join(',')); }
console.log(fail ? fail + ' FAILED' : 'ALL PASS'); process.exit(fail ? 1 : 0);
