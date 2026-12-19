import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SITE_URL,
  detectIntent,
  fallbackReplyFor,
  hasLetters,
  isAckOnly,
  normalizeFa,
  toAsciiDigits,
  truncateUtf8Bytes,
} from '../src/rules.js';

test('normalizeFa unifies Arabic/Persian letters, digits and ZWNJ', () => {
  assert.equal(normalizeFa('سلام، وقت بخير'), 'سلام وقت بخیر');
  assert.equal(normalizeFa('آدرس فروشگاه كجاست؟'), 'ادرس فروشگاه کجاست ?');
  assert.equal(normalizeFa('قیمت ۱۲۳ تومان'), 'قیمت 123 تومان');
  assert.equal(normalizeFa('مي‌خوام'), 'می خوام');
  assert.equal(normalizeFa('سلام   دنیا'), 'سلام دنیا');
});

test('toAsciiDigits converts Persian and Arabic digits', () => {
  assert.equal(toAsciiDigits('۰۹۲۲۲۳۷۱۵۳۵'), '09222371535');
  assert.equal(toAsciiDigits('١٢٣٤'), '1234');
});

test('truncateUtf8Bytes never splits a multi-byte character', () => {
  const s = 'سلام دنیا'; // each Persian letter = 2 bytes
  assert.equal(truncateUtf8Bytes(s, 100), s);
  const cut = truncateUtf8Bytes(s, 7); // 3 letters = 6 bytes, 4th would make 8
  assert.equal(cut, 'سلا');
  assert.ok(Buffer.byteLength(cut, 'utf8') <= 7);
  assert.equal(truncateUtf8Bytes('سلام🌹', 9), 'سلام'); // emoji is 4 bytes
});

test('isAckOnly detects thanks/acks but not real questions', () => {
  for (const s of ['مرسی', 'ممنون', 'خیلی ممنون', 'مرسی ممنون', 'باشه', 'اوکی', 'ok', 'thanks', 'مرسی از لطفتون', 'ممنون از شما']) {
    assert.equal(isAckOnly(s), true, `expected ack: ${s}`);
  }
  for (const s of ['مرسی، قیمت دریل چنده؟', 'ممنون میشم قیمت رو بگید', 'سلام', 'باشه سفارش بده', 'قیمت', 'اوکی پیج اینستا چیه']) {
    assert.equal(isAckOnly(s), false, `expected NOT ack: ${s}`);
  }
});

test('hasLetters ignores emoji-only messages', () => {
  assert.equal(hasLetters('👍'), false);
  assert.equal(hasLetters('🌹❤️'), false);
  assert.equal(hasLetters('سلام'), true);
});

test('detectIntent understands common Persian DM variations', () => {
  const cases = [
    ['سلام', 'greeting'],
    ['سلام وقت بخیر', 'greeting'],
    ['سلام، خوبی؟', 'greeting'],
    ['سَلام', 'greeting'],
    ['قیمت دریل چقدره؟', 'price'],
    ['قیمت چکش چنده', 'price'],
    ['قیمت‌ها رو می‌خوام', 'price'],
    ['دریل شارژی چند؟', 'price'],
    ['دریل شارژی موجوده؟', 'product'],
    ['پیچ گوشتی برقی دارید؟', 'product'],
    ['می‌خوام یه آچار بفرستید', 'product'],
    ['آدرس فروشگاه کجاست؟', 'address'],
    ['ادرستون کجاست', 'address'],
    ['کجایید؟', 'address'],
    ['ساعت کاریتون چنده؟', 'working_hours'],
    ['شنبه‌ها باز هستید؟', 'working_hours'],
    ['از چند تا چند بازید؟', 'working_hours'],
    ['شماره تماس فروشگاه چنده؟', 'phone'],
    ['تلفنتون رو می‌دید؟', 'phone'],
    ['سایتتون چیه؟', 'website'],
    ['لینک فروشگاه رو می‌خوام', 'website'],
    ['پیج اینستاگرامتون چیه؟', 'instagram'],
    ['آیدی اینستا', 'instagram'],
    ['حضوری هم فروش دارید؟', 'sales_channels'],
    ['ارسال به شیراز دارید؟', 'store_question'],
    ['گارانتی محصولات چطوره؟', 'store_question'],
  ];
  for (const [text, expected] of cases) {
    assert.equal(detectIntent(text), expected, `intent for "${text}"`);
  }
  assert.equal(detectIntent('👍'), null);
  assert.equal(detectIntent(''), null);
});

test('fallback replies keep links out of the text and only add one when no button is possible', () => {
  for (const intent of ['greeting', 'website', 'price', 'product', 'order', 'store_question', 'sales_channels']) {
    const text = fallbackReplyFor(intent);
    assert.ok(text.includes('دکمه زیر'), `button hint for ${intent}`);
    assert.ok(!text.includes(SITE_URL), `raw link must stay out of ${intent}`);
    assert.ok(fallbackReplyFor(intent, { withLink: true }).includes(SITE_URL));
  }
  assert.ok(fallbackReplyFor('address').includes('تاکستان'));
  assert.ok(fallbackReplyFor('phone').includes('۰۹۲۲۲۳۷۱۵۳۵'));
  assert.ok(fallbackReplyFor('working_hours').includes('۸ صبح'));
  assert.ok(fallbackReplyFor('instagram').includes('@Berand_abzarr'));
  assert.ok(!fallbackReplyFor('address').includes(SITE_URL));
  assert.equal(fallbackReplyFor('thanks'), null);
  assert.equal(fallbackReplyFor('irrelevant'), null);
});
