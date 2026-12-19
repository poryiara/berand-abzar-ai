/**
 * Deterministic store knowledge + keyword rules.
 * Used for:
 *  1) fast local ignores (thanks / acks / emoji-only)
 *  2) a safe fallback answer when the AI is unavailable or returns something unsafe
 */

export const STORE = Object.freeze({
  name: 'فروشگاه برند ابزار',
  address: 'تاکستان، نبش خیابان هاشمی‌نژاد',
  hours: 'هر روز از ساعت ۸ صبح تا ۸ شب',
  phone: '۰۹۲۲۲۳۷۱۵۳۵',
  phoneDigits: '09222371535',
  site: 'https://Berandabzar.ir',
  instagram: '@Berand_abzarr',
});

export const SITE_URL = STORE.site;

/**
 * Intents whose answer is followed by the "view store" button (official API / demo)
 * or the store link (plain-text transports). The reply text itself never contains
 * the raw link for these intents.
 */
export const CTA_INTENTS = new Set([
  'greeting',
  'price',
  'product',
  'order',
  'website',
  'store_question',
  'sales_channels',
]);

/** @deprecated kept for backwards compatibility with older imports */
export const LINK_REQUIRED_INTENTS = CTA_INTENTS;

/** Label of the CTA button (Instagram button titles are short). */
export const SITE_BUTTON_TITLE = 'مشاهده محصولات';

/** The CTA button shown under replies for CTA intents. */
export const SITE_BUTTON = Object.freeze({ title: SITE_BUTTON_TITLE, url: STORE.site });

export const ALLOWED_INTENTS = [
  'greeting',
  'address',
  'working_hours',
  'phone',
  'website',
  'instagram',
  'sales_channels',
  'price',
  'product',
  'order',
  'store_question',
  'thanks',
  'irrelevant',
];

/**
 * Canned, trustworthy fallback answers (also used when AI is down).
 * These texts do NOT contain the raw store link; transports show the CTA button
 * (or append the link themselves via `fallbackReplyFor(intent, { withLink: true })`).
 */
export const FALLBACK_REPLIES = Object.freeze({
  greeting: `سلام، وقت شما هم بخیر 🌹
به فروشگاه برند ابزار خوش اومدید.
در خدمتتون هستیم تا برای انتخاب و خرید ابزار مناسب راهنماییتون کنیم. ❤️
برای مشاهده محصولات و ثبت سفارش از دکمه زیر استفاده کنید.`,

  address: `فروشگاه برند ابزار در تاکستان، نبش خیابان هاشمی‌نژاد قرار داره. 📍
خوشحال می‌شیم حضوری هم میزبانتون باشیم.`,

  working_hours: `هر روز از ساعت ۸ صبح تا ۸ شب در خدمتتون هستیم. 🌹`,

  phone: `برای ارتباط مستقیم با ما می‌تونید با شماره زیر تماس بگیرید:
📞 ${STORE.phone}`,

  website: `سایت رسمی فروشگاه برند ابزار در دسترسه 🌹
می‌تونید محصولات رو مشاهده کنید، قیمت‌ها رو بررسی کنید و سفارش خودتون رو آنلاین ثبت کنید.
برای ورود به سایت از دکمه زیر استفاده کنید.`,

  instagram: `آیدی رسمی ما:
📱 ${STORE.instagram}`,

  sales_channels: `بله، هم فروش حضوری داریم و هم فروش آنلاین از طریق سایت. ❤️
برای مشاهده محصولات از دکمه زیر استفاده کنید.`,

  price: `قیمت محصولات به‌صورت به‌روز در سایت فروشگاه درج شده 🌹
برای دیدن قیمت دقیق و ثبت سفارش از دکمه زیر استفاده کنید.`,

  product: `محصول موردنظرتون رو می‌تونید در سایت فروشگاه ببینید و موجودی‌ش رو بررسی کنید 🌹
برای مشاهده محصولات و ثبت سفارش از دکمه زیر استفاده کنید.`,

  order: `برای ثبت سفارش کافیه از سایت فروشگاه اقدام کنید 🌹
برای مشاهده محصولات و ثبت سفارش آنلاین از دکمه زیر استفاده کنید.`,

  store_question: `برای اطلاع دقیق از این موضوع، با ما تماس بگیرید یا در سایت فروشگاه بررسی کنید 🌹
📞 ${STORE.phone}
از دکمه زیر برای مشاهده سایت فروشگاه استفاده کنید.`,
});

/** Convert Persian/Arabic digits to ASCII. */
export function toAsciiDigits(input) {
  return String(input ?? '')
    .replace(/[۰-۹]/g, (d) => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d)))
    .replace(/[٠-٩]/g, (d) => String('٠١٢٣٤٥٦٧٨٩'.indexOf(d)));
}

/** Truncate a string to at most `maxBytes` UTF-8 bytes without cutting a character. */
export function truncateUtf8Bytes(input, maxBytes) {
  const s = String(input ?? '');
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return s;
  let out = '';
  let bytes = 0;
  for (const ch of s) {
    const size = Buffer.byteLength(ch, 'utf8');
    if (bytes + size > maxBytes) break;
    out += ch;
    bytes += size;
  }
  return out;
}

/** Normalize Persian text for matching (letters, digits, spaces, ?). */
export function normalizeFa(input) {
  let s = String(input ?? '');
  s = s.replace(/[\u064B-\u065F\u0670\u0640]/g, ''); // diacritics + tatweel
  s = s
    .replace(/[يى]/g, 'ی')
    .replace(/ك/g, 'ک')
    .replace(/[ةۀ]/g, 'ه')
    .replace(/[أإآٱ]/g, 'ا')
    .replace(/ؤ/g, 'و')
    .replace(/ئ/g, 'ی');
  s = s.replace(/[\u200c\u200d\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, ' ');
  s = toAsciiDigits(s).toLowerCase();
  s = s.replace(/[؟?]/g, ' ? ');
  s = s.replace(/[^\p{L}\p{N}\s?]/gu, ' ');
  s = s.replace(/\s+/g, ' ').trim();
  return s;
}

export function hasLetters(text) {
  return /\p{L}/u.test(String(text ?? ''));
}

const ACK_PHRASES = new Set([
  'مرسی',
  'ممنون',
  'ممنونم',
  'متشکرم',
  'سپاس',
  'سپاسگزارم',
  'تشکر',
  'خیلی ممنون',
  'خیلی مرسی',
  'ممنون از شما',
  'ممنون از لطفتون',
  'ممنون از لطفت',
  'دستت درد نکنه',
  'دستتون درد نکنه',
  'لطف کردی',
  'لطف کردید',
  'خدا قوت',
  'خداحافظ',
  'خدانگهدار',
  'فعلا',
  'باشه',
  'اوکی',
  'ok',
  'okay',
  'thanks',
  'thank you',
  'thx',
  'tnx',
  'bye',
  'goodbye',
  'عالیه',
  'خوبه',
  'حله',
  'فهمیدم',
  'باشه ممنون',
  'باشه مرسی',
  'اوکی ممنون',
  'اوکی مرسی',
]);

const ACK_WORDS = new Set([
  'مرسی',
  'ممنون',
  'ممنونم',
  'متشکرم',
  'سپاس',
  'سپاسگزارم',
  'تشکر',
  'خیلی',
  'زیاد',
  'از',
  'لطف',
  'لطفت',
  'لطفتون',
  'شما',
  'شما',
  'دستت',
  'دستتون',
  'درد',
  'نکنه',
  'کردی',
  'کردید',
  'خدا',
  'قوت',
  'خداحافظ',
  'خدانگهدار',
  'فعلا',
  'باشه',
  'اوکی',
  'ok',
  'okay',
  'thanks',
  'thank',
  'you',
  'thx',
  'tnx',
  'bye',
  'goodbye',
  'عالیه',
  'عالی',
  'خوبه',
  'حله',
  'فهمیدم',
  'چشم',
  'حتما',
]);

/** True for bare "thanks / ok / bye" messages that need no reply. */
export function isAckOnly(raw) {
  const norm = normalizeFa(raw);
  if (!norm) return false;
  if (ACK_PHRASES.has(norm)) return true;
  const tokens = norm.split(' ').filter(Boolean);
  if (tokens.length === 0 || tokens.length > 4) return false;
  return tokens.every((t) => ACK_WORDS.has(t));
}

const hasAny = (text, words) => words.some((w) => text.includes(w));

const GREETING_WORDS = [
  'سلام',
  'سلام علیکم',
  'وقت بخیر',
  'وقتتون بخیر',
  'روز بخیر',
  'روزتون بخیر',
  'صبح بخیر',
  'صبحتون بخیر',
  'عصر بخیر',
  'شب بخیر',
  'شبتون بخیر',
  'درود',
  'hi',
  'hello',
  'hey',
];

const PRICE_WORDS = [
  'قیمت',
  'چقدر',
  'چنده',
  'چند هست',
  'چند می',
  'هزینه',
  'نرخ',
  'تومان',
  'تومن',
  'ارزون',
  'گرون',
  'تخفیف',
  'چند؟',
];

const PRODUCT_WORDS = [
  'موجود',
  'موجوده',
  'موجودی',
  'دارید',
  'دارین',
  'خرید',
  'سفارش',
  'میخوام',
  'می خوام',
  'بفرست',
  'بفرستید',
  'ارسال',
  'پست',
  'تحویل',
  'گارانتی',
  'ضمانت',
  'اورجینال',
  'اصل هست',
  'دریل',
  'پیچگوشتی',
  'پیچ گوشتی',
  'آچار',
  'چکش',
  'اره',
  'فرز',
  'مته',
  'پیچ',
  'جوش',
  'کمپرسور',
  'پمپ',
  'نردبان',
  'انبردست',
  'کاتر',
  'گیره',
  'سوهان',
  'سنباده',
  'برش',
  'شارژ',
  'باتری',
  'ابزار برقی',
  'ابزار دستی',
];

/**
 * Quick deterministic intent guess (only used for fallback / when AI is off).
 * Returns an intent string or null.
 */
export function detectIntent(raw) {
  const n = normalizeFa(raw);
  if (!n) return null;
  const compact = n.replace(/\s+/g, ' ').trim();

  // 1) Address
  if (
    hasAny(compact, ['ادرس', 'نشانی', 'لوکیشن', 'موقعیت', 'روی نقشه', 'مپ ', ' map']) ||
    (hasAny(compact, ['کجا']) && hasAny(compact, ['فروشگاه', 'مغازه', 'شعبه', 'بازار', 'برند ابزار'])) ||
    /^(کجا|کجاست|کجا هستید|کجا هستین|کجایید|کجایین)(?:\s|\?|$)/.test(compact)
  ) {
    return 'address';
  }

  // 2) Working hours
  if (
    hasAny(compact, [
      'ساعت کاری',
      'ساعت کار',
      'ساعات کاری',
      'ساعات کار',
      'چه ساعتی',
      'از چند تا چند',
      'چند تا چند',
      'تا چند',
      'باز هستید',
      'باز هستین',
      'بازید',
      'تعطیل',
      'جمعه باز',
      'ساعت چند',
      'ساعتش',
      'ساعت فروشگاه',
      'ساعت مغازه',
      'ساعت باز',
    ])
  ) {
    return 'working_hours';
  }

  // 3) Phone
  if (
    hasAny(compact, [
      'شماره تماس',
      'شماره تلفن',
      'شماره',
      'تلفن',
      'تماس بگیرم',
      'زنگ بزنم',
      'تماس با',
      'شمارتون',
      'شمارهتون',
      'phone',
      'call',
    ])
  ) {
    return 'phone';
  }

  // 4) Instagram
  if (hasAny(compact, ['اینستا', 'اینستاگرام', 'پیج', 'ایدی', 'اکانت', 'instagram'])) {
    return 'instagram';
  }

  // 5) Website
  if (
    hasAny(compact, ['سایت', 'وبسایت', 'وب سایت', 'فروشگاه اینترنتی', 'لینک', 'website', 'site'])
  ) {
    return 'website';
  }

  // 6) In-person / online sales
  if (hasAny(compact, ['حضوری', 'مغازه دارید', 'شعبه دارید', 'فروشگاه فیزیکی'])) {
    return 'sales_channels';
  }

  // 7) Price
  if (
    hasAny(compact, PRICE_WORDS) ||
    /(?:^|\s)چند(?:\s|\?|$)/.test(compact) // after hours/phone checks, "چند" usually asks price
  ) {
    return 'price';
  }

  // 8) Store related question we don't have exact data for
  if (
    compact.includes('?') &&
    hasAny(compact, ['فروشگاه', 'برند ابزار', 'سفارش', 'ارسال', 'گارانتی', 'ضمانت', 'اصالت', 'عمده', 'فاکتور', 'محصول', 'کالا', 'خرید'])
  ) {
    return 'store_question';
  }

  // 9) Product / order / availability
  if (hasAny(compact, PRODUCT_WORDS) || (compact.includes('?') && hasAny(compact, ['ابزار', 'کالا']))) {
    return 'product';
  }

  // 10) Greeting (last, so "سلام قیمت دریل" is treated as price)
  if (hasAny(compact, GREETING_WORDS)) {
    return 'greeting';
  }

  return null;
}

/**
 * @param {string} intent
 * @param {{ withLink?: boolean }} [options] withLink appends the store link for
 *   transports that cannot show a button (CLI, Instagram unofficial bridge).
 */
export function fallbackReplyFor(intent, { withLink = false } = {}) {
  if (!Object.prototype.hasOwnProperty.call(FALLBACK_REPLIES, intent)) return null;
  const text = FALLBACK_REPLIES[intent];
  if (withLink && CTA_INTENTS.has(intent) && !text.includes(SITE_URL)) {
    return `${text}\n🌐 ${SITE_URL}`;
  }
  return text;
}
