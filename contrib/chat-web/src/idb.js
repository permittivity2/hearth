// The IndexedDB bridge of the encrypted store (hearth-chat-store's JournalBackend): the store hands out its changed
// records ({cleared, changes: [[name, base64 | null]]}) and this writes them, one transaction per batch. The records
// are already encrypted under blinded names; this file never sees a message. Beside them, one value that is not a
// record: this browser's wrapped device key = { key, iv, ct }: `key` is a NON-EXTRACTABLE WebCrypto AES-GCM key (the
// browser keeps it and will not hand it out as bytes), `ct` the core's 32-byte device key wrapped by it.
//
// One database per account in this browser, named by a hash of the address (the name alone says nothing readable).

const RECORDS = 'journal';
const KEYS = 'keys';

function req(r) {
  return new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
}
function done(tx) {
  return new Promise((resolve, reject) => { tx.oncomplete = () => resolve(); tx.onerror = () => reject(tx.error); tx.onabort = () => reject(tx.error || new Error('aborted')); });
}

export async function dbName(address) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`hearth-chat:${address.toLowerCase()}`));
  return 'hearth-chat-' + [...new Uint8Array(d)].slice(0, 12).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export class Idb {
  static async open(address, idb = indexedDB) {
    const name = await dbName(address);
    const open = idb.open(name, 1);
    open.onupgradeneeded = () => {
      const db = open.result;
      if (!db.objectStoreNames.contains(RECORDS)) db.createObjectStore(RECORDS);
      if (!db.objectStoreNames.contains(KEYS)) db.createObjectStore(KEYS);
    };
    const db = await req(open);
    return new Idb(db, name, idb);
  }
  constructor(db, name, idb) { this.db = db; this.name = name; this.idb = idb; }

  async records() {
    const tx = this.db.transaction(RECORDS, 'readonly');
    const s = tx.objectStore(RECORDS);
    const [keys, vals] = await Promise.all([req(s.getAllKeys()), req(s.getAll())]);
    return keys.map((k, i) => [k, vals[i]]);
  }
  async apply({ cleared, changes }) {
    if (!cleared && !changes.length) return;
    const tx = this.db.transaction(RECORDS, 'readwrite');
    const s = tx.objectStore(RECORDS);
    if (cleared) s.clear();
    for (const [n, v] of changes) { if (v === null) s.delete(n); else s.put(v, n); }
    await done(tx);
  }
  async getDeviceKey() {
    const tx = this.db.transaction(KEYS, 'readonly');
    return (await req(tx.objectStore(KEYS).get('device'))) || null;
  }
  async putDeviceKey(v) {
    const tx = this.db.transaction(KEYS, 'readwrite');
    tx.objectStore(KEYS).put(v, 'device');
    await done(tx);
  }
  // the chat reset's epoch this browser set chat up under (the server's `reset_epoch`), next to the store; 0 = the realm had no reset epoch then
  async getEpoch() {
    const tx = this.db.transaction(KEYS, 'readonly');
    const v = await req(tx.objectStore(KEYS).get('epoch'));
    return Number.isInteger(v) ? v : null;
  }
  async putEpoch(n) {
    const tx = this.db.transaction(KEYS, 'readwrite');
    tx.objectStore(KEYS).put(n, 'epoch');
    await done(tx);
  }
  // the reset: every record, the wrapped device key and the epoch (the core's wipe_local_chat_store erases the records;
  // the wrapped key is the page's own, the core cannot reach it)
  async wipeAll() {
    const tx = this.db.transaction([RECORDS, KEYS], 'readwrite');
    tx.objectStore(RECORDS).clear();
    tx.objectStore(KEYS).clear();
    await done(tx);
  }
  async destroy() {
    this.db.close();
    await req(this.idb.deleteDatabase(this.name));
  }
}

// The same interface in memory (the Node tests; the page never uses it).
export class MemIdb {
  constructor() { this.map = new Map(); this.dk = null; this.epoch = null; }
  async records() { return [...this.map]; }
  async apply({ cleared, changes }) {
    if (cleared) this.map.clear();
    for (const [n, v] of changes) { if (v === null) this.map.delete(n); else this.map.set(n, v); }
  }
  async getDeviceKey() { return this.dk; }
  async putDeviceKey(v) { this.dk = v; }
  async getEpoch() { return this.epoch; }
  async putEpoch(n) { this.epoch = n; }
  async wipeAll() { this.map.clear(); this.dk = null; this.epoch = null; }
  async destroy() { this.map.clear(); this.dk = null; this.epoch = null; }
}
