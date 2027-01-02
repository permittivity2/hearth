// The alpha notice (Gardner, 2026-12-31: chat goes to a few friendly people as ALPHA). One place for the words, so the
// phone apps can take them verbatim: the banner on every screen, and the short page behind "What does alpha mean?".
// Change the words here only.

export const ALPHA_NOTICE = 'Hearth Chat is alpha software. Use it at your own risk: messages can be lost, and it can change or break without notice.';
export const ALPHA_LINK = 'What does alpha mean?';

export const ALPHA_PAGE = {
  title: 'What "alpha" means for Hearth Chat',
  intro: 'Alpha means a few friendly people use chat early, while it is still being built. Use it for messages you can afford to lose.',
  risks: {
    heading: 'What may go wrong',
    items: [
      'Messages can be lost. If you lose the chat key this device keeps (a cleared browser, a lost phone) and have no other device that is set up, the messages on it cannot be read again.',
      'A new version may need a reset: your conversations on a device may have to start over between versions. Chat has been reset before, and a later version may do it again.',
      'Nobody can recover your messages for you. The server never has a key to your messages, so the people who run it cannot bring them back.',
      'No outside security review has been done yet. Until one is, treat chat as a preview.',
      'Things can change or break without notice.',
    ],
  },
  facts: {
    heading: 'What is already true',
    items: [
      'Chat is end-to-end encrypted: only the people in a conversation can read it.',
      'The server holds only encrypted messages (ciphertext) it has no key for. It never sees what you write, a conversation’s name, or a reaction.',
      'Your messages are also encrypted on each device, under a key the device keeps itself. Nobody types anything to open chat.',
    ],
  },
};
