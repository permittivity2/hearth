// The copy deck, in one place (tracker: 2026-12-28_feature_chat-requirements/setup-copy.md; the phone apps take these
// strings verbatim). The `first.*`, `reset.*`, `forget.*` and `keys.*` keys are chat's own (first use without words,
// Vault model V1a: deck section 10). The strict.*, sheet.*, new.*, old.*, lost.* and unlock.* keys are deck section 9, which
// is now the VAULT ENROLMENT (later, V2b): kept here, tested, not shown in chat's flow. Keys 9.1-9.5 are the deck's own; the keys marked EXTRA are this page's
// small additions (buttons and hints the deck has no row for) and are plain words by the deck's rules: no "end-to-end",
// no "MLS", no "encrypted" on the first screen. Change the words here only.

export const COPY = Object.freeze({
  // 10. chat first use, no words (V1a). `<realm name>` is filled in by tf() from the realm's own name.
  'first.title': 'Private chat',
  'first.body': 'Only the people in a chat can read it. Not even <realm name>.',
  'first.button': 'Set up chat',
  'first.working': 'Setting up…',
  'forget.confirm': 'This erases chat on this browser and it stops being one of your chat devices. Chats on your other devices stay.',
  'keys.title': 'Chat on this browser',
  'keys.body': 'Nothing is typed to open chat here: this browser keeps its own key to it. On a computer other people use, choose Forget chat on this browser when you are done.',
  'keys.name': 'This browser is named in your device list as',
  'keys.rename': 'Changing the name comes in a later version.',

  // 9 (now the Vault enrolment, later). 9.1 first device (three steps)
  'strict.1.title': 'Your chat key',
  'strict.1.body': 'These four words are the only key to your chats. Hearth cannot reset them.',
  'strict.1.save': 'Save to password manager',
  'strict.1.print': 'Print recovery sheet',
  'strict.1.next': 'I saved them',
  'strict.2.title': 'Type them once',
  'strict.2.body': 'To make sure you have them.',
  'strict.2.err': 'Those are not the same words. Look again.',
  'strict.3.title': 'Chat is ready',
  'strict.3.body': "Face ID (or your phone's lock) opens it from now on.",
  // 9.2 recovery sheet
  'sheet.title': 'Hearth chat recovery sheet',
  'sheet.words': 'the four words + the same words as a QR code',
  'sheet.date': 'Made on <date> for <account address>',
  'sheet.line': 'Keep it somewhere safe. Anyone with this sheet and your Hearth password can read your chats.',
  // 9.3 new device (the QR approval comes with the next release; until then a new browser uses the words)
  'new.title': 'Add this device',
  'new.qr.body': 'On your other device: Chat, Add a device, scan this.',
  'new.qr.done': 'Approve on your other device.',
  'new.words': 'Use my words instead',
  'new.scan': 'Scan my recovery sheet',
  'new.words.label': 'Your four words',
  'old.approve.title': 'Add "<device name>"?',
  'old.approve.button': 'Approve',
  'old.approve.deny': 'Not me',
  // 9.4 lost everything
  'lost.body': 'Without your four words or another device, your old chats cannot be read. You can start again.',
  'lost.button': 'Start again',
  // 9.5 reset (alpha accounts, once, at the strict release)
  'reset.body': 'Chat has been reset. Set it up again.',
  'reset.button': 'Set up chat',

  // EXTRA (not in the deck)
  'strict.3.body.web': 'A web page has no Face ID: chat asks for your four words as often as the lock setting says.',
  'strict.1.show': 'Show',
  'strict.1.hide': 'Hide',
  'strict.1.saved': 'Your browser may now offer to save them. If it does not, print the sheet.',
  'strict.1.more': 'More options',
  'strict.1.animals': 'Use 10 animals instead of words',
  'strict.1.words': 'Use four words (recommended)',
  'strict.2.label': 'Your four words',
  'strict.2.next': 'Done',
  'strict.2.back': 'Show the words again',
  'strict.3.next': 'Open chat',
  'unlock.label': 'Your four words',
  'unlock.wrong': 'Those are not your words.',
  'unlock.shape': 'Type your four words, with a space between them.',
  'unlock.animals': 'Pick your 10 animals in order.',
  'words.bad': 'Those are not four of the words Hearth gives. Look again.',
});

export const t = (key) => {
  if (!(key in COPY)) throw new Error(`no copy for ${key}`);
  return COPY[key];
};
// a line with <placeholders> filled in: tf('first.body', { 'realm name': 'MailMasker' })
export const tf = (key, vars = {}) => t(key).replace(/<([^<>]+)>/g, (m, k) => (k in vars ? String(vars[k]) : m));

// the date on the recovery sheet, in the person's own way
export function sheetDate(now = new Date()) {
  return now.toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' });
}
