import crypto from "node:crypto";
import net from "node:net";
import tls from "node:tls";

/**
 * Encode a RouterOS API word length according to the binary API specification.
 * @param {number} len Byte length of the word
 * @returns {Buffer}
 */
export function encodeWordLength(len) {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  if (len < 0x4000) {
    const val = len | 0x8000;
    return Buffer.from([(val >> 8) & 0xff, val & 0xff]);
  }
  if (len < 0x200000) {
    const val = len | 0xc00000;
    return Buffer.from([(val >> 16) & 0xff, (val >> 8) & 0xff, val & 0xff]);
  }
  if (len < 0x10000000) {
    const val = len | 0xe0000000;
    return Buffer.from([
      (val >>> 24) & 0xff,
      (val >>> 16) & 0xff,
      (val >>> 8) & 0xff,
      val & 0xff,
    ]);
  }
  const buf = Buffer.allocUnsafe(5);
  buf[0] = 0xf0;
  buf.writeUInt32BE(len >>> 0, 1);
  return buf;
}

/**
 * Decode a RouterOS API word length from a buffer at the given offset.
 * Returns null if more bytes are needed.
 * @param {Buffer} buf
 * @param {number} offset
 * @returns {{ length: number, bytesRead: number } | null}
 */
export function decodeWordLength(buf, offset = 0) {
  if (offset >= buf.length) {
    return null;
  }

  const first = buf[offset];

  if ((first & 0x80) === 0x00) {
    return { length: first, bytesRead: 1 };
  }
  if ((first & 0xc0) === 0x80) {
    if (offset + 2 > buf.length) return null;
    const length = ((first & ~0xc0) << 8) + buf[offset + 1];
    return { length, bytesRead: 2 };
  }
  if ((first & 0xe0) === 0xc0) {
    if (offset + 3 > buf.length) return null;
    const length =
      ((first & ~0xe0) << 16) + (buf[offset + 1] << 8) + buf[offset + 2];
    return { length, bytesRead: 3 };
  }
  if ((first & 0xf0) === 0xe0) {
    if (offset + 4 > buf.length) return null;
    const length =
      ((first & ~0xf0) << 24) +
      (buf[offset + 1] << 16) +
      (buf[offset + 2] << 8) +
      buf[offset + 3];
    return { length: length >>> 0, bytesRead: 4 };
  }
  if ((first & 0xf8) === 0xf0) {
    if (offset + 5 > buf.length) return null;
    const length = buf.readUInt32BE(offset + 1);
    return { length, bytesRead: 5 };
  }

  throw new Error(`Invalid RouterOS API word length prefix: 0x${first.toString(16)}`);
}

/**
 * Encode a RouterOS API sentence (array of words) into a wire Buffer.
 * @param {string[]} words
 * @returns {Buffer}
 */
export function encodeSentence(words) {
  const parts = [];
  for (const word of words) {
    const wordBuf = Buffer.from(String(word), "utf8");
    parts.push(encodeWordLength(wordBuf.length), wordBuf);
  }
  parts.push(Buffer.from([0x00]));
  return Buffer.concat(parts);
}

/**
 * Parse a raw array of sentence words into { type, attributes }.
 * @param {string[]} words
 * @returns {{ type: string, attributes: Record<string, string> }}
 */
export function parseSentence(words) {
  const type = words[0] || "";
  const attributes = {};

  for (let i = 1; i < words.length; i += 1) {
    const word = words[i];
    if (word.startsWith("=")) {
      const sepIndex = word.indexOf("=", 1);
      if (sepIndex !== -1) {
        const key = word.slice(1, sepIndex);
        const value = word.slice(sepIndex + 1);
        attributes[key] = value;
      } else {
        attributes[word.slice(1)] = "";
      }
    }
  }

  return { type, attributes };
}

/**
 * Stateful parser that accumulates incoming TCP chunks and emits complete sentences.
 */
export class SentenceParser {
  constructor() {
    this.buffer = Buffer.alloc(0);
    this.currentWords = [];
  }

  /**
   * Feed a chunk of bytes and return all completed sentences.
   * @param {Buffer} chunk
   * @returns {Array<{ type: string, attributes: Record<string, string> }>}
   */
  push(chunk) {
    this.buffer =
      this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);

    const sentences = [];
    let offset = 0;

    while (offset < this.buffer.length) {
      const lenInfo = decodeWordLength(this.buffer, offset);
      if (!lenInfo) {
        break;
      }

      const wordStart = offset + lenInfo.bytesRead;
      const wordEnd = wordStart + lenInfo.length;

      if (wordEnd > this.buffer.length) {
        break;
      }

      if (lenInfo.length === 0) {
        if (this.currentWords.length > 0) {
          sentences.push(parseSentence(this.currentWords));
          this.currentWords = [];
        }
      } else {
        this.currentWords.push(this.buffer.toString("utf8", wordStart, wordEnd));
      }

      offset = wordEnd;
    }

    if (offset > 0) {
      this.buffer = this.buffer.subarray(offset);
    }

    return sentences;
  }
}

/**
 * Compute legacy RouterOS (< 6.43) MD5 challenge response.
 * @param {string} password
 * @param {string} hexChallenge
 * @returns {string}
 */
export function computeLegacyChallengeResponse(password, hexChallenge) {
  const hash = crypto.createHash("md5");
  hash.update(Buffer.from([0x00]));
  hash.update(Buffer.from(String(password), "utf8"));
  hash.update(Buffer.from(String(hexChallenge), "hex"));
  return `00${hash.digest("hex")}`;
}

/**
 * Minimal zero-dependency RouterOS Binary API client (ports 8728 / 8729 TLS).
 * Compatible with RouterOS v6 (< 6.43 legacy auth and >= 6.43 plaintext auth) and v7.
 */
export class RouterOsApiClient {
  constructor({ host, port, useTls = false, tlsInsecure = false, timeoutMs = 4500 }) {
    this.host = host;
    this.port = port || (useTls ? 8729 : 8728);
    this.useTls = useTls;
    this.tlsInsecure = tlsInsecure;
    this.timeoutMs = timeoutMs;
    this.socket = null;
    this.parser = new SentenceParser();
    this.pending = null;
    this.closed = false;
  }

  connect() {
    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          this.close();
          reject(new Error(`Connection timed out after ${this.timeoutMs}ms`));
        }
      }, this.timeoutMs);

      const onConnect = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve();
        }
      };

      const socket = this.useTls
        ? tls.connect(
            {
              host: this.host,
              port: this.port,
              rejectUnauthorized: !this.tlsInsecure,
            },
            onConnect
          )
        : net.createConnection({ host: this.host, port: this.port }, onConnect);

      this.socket = socket;

      socket.on("data", (chunk) => {
        let sentences;
        try {
          sentences = this.parser.push(chunk);
        } catch (err) {
          this._failPending(err);
          this.close();
          return;
        }

        for (const sentence of sentences) {
          this._handleSentence(sentence);
        }
      });

      socket.on("error", (err) => {
        clearTimeout(timer);
        if (!settled) {
          settled = true;
          reject(err);
        }
        this._failPending(err);
      });

      socket.on("close", () => {
        clearTimeout(timer);
        this.closed = true;
        if (!settled) {
          settled = true;
          reject(new Error("Connection closed before handshake completed"));
        }
        this._failPending(new Error("RouterOS API connection closed unexpectedly"));
      });
    });
  }

  _handleSentence(sentence) {
    const active = this.pending;
    if (!active) {
      return;
    }

    if (sentence.type === "!re") {
      active.rows.push(sentence.attributes);
      return;
    }

    if (sentence.type === "!trap") {
      active.trapError =
        sentence.attributes.message ||
        sentence.attributes.category ||
        "RouterOS API trap error";
      return;
    }

    if (sentence.type === "!fatal") {
      const msg = sentence.attributes.message || "RouterOS API fatal error";
      this._finishPending(new Error(msg), null);
      this.close();
      return;
    }

    if (sentence.type === "!done") {
      if (active.trapError) {
        this._finishPending(new Error(active.trapError), null);
      } else {
        this._finishPending(null, {
          rows: active.rows,
          doneAttributes: sentence.attributes,
        });
      }
    }
  }

  _finishPending(err, result) {
    const active = this.pending;
    if (!active) return;
    this.pending = null;
    clearTimeout(active.timer);
    if (err) {
      active.reject(err);
    } else {
      active.resolve(result);
    }
  }

  _failPending(err) {
    this._finishPending(err, null);
  }

  /**
   * Execute a single RouterOS API command and return { rows, doneAttributes }.
   * @param {string[]} words
   * @param {number} [timeoutMs]
   * @returns {Promise<{ rows: Array<Record<string, string>>, doneAttributes: Record<string, string> }>}
   */
  command(words, timeoutMs = this.timeoutMs) {
    return new Promise((resolve, reject) => {
      if (!this.socket || this.closed) {
        reject(new Error("RouterOS API socket is not connected"));
        return;
      }
      if (this.pending) {
        reject(new Error("Another RouterOS API command is already in flight"));
        return;
      }

      const timer = setTimeout(() => {
        this._finishPending(
          new Error(`Request timed out after ${timeoutMs}ms`),
          null
        );
        this.close();
      }, timeoutMs);

      this.pending = {
        rows: [],
        trapError: null,
        timer,
        resolve,
        reject,
      };

      const payload = encodeSentence(words);
      this.socket.write(payload, (err) => {
        if (err) {
          this._finishPending(err, null);
        }
      });
    });
  }

  /**
   * Authenticate with RouterOS (supports both >= 6.43/v7 and legacy < 6.43 challenge login).
   * @param {string} user
   * @param {string} pass
   */
  async login(user, pass) {
    const first = await this.command([
      "/login",
      `=name=${user}`,
      `=password=${pass}`,
    ]);

    // Legacy RouterOS (< 6.43) responds with !done and =ret=<hex-challenge>
    if (first.doneAttributes && first.doneAttributes.ret) {
      const response = computeLegacyChallengeResponse(
        pass,
        first.doneAttributes.ret
      );
      await this.command([
        "/login",
        `=name=${user}`,
        `=response=${response}`,
      ]);
    }
  }

  close() {
    this.closed = true;
    if (this.socket) {
      this.socket.destroy();
      this.socket = null;
    }
  }
}
