"use strict";

const DEFAULT_MAX_BYTES = 10 * 1024 * 1024;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isPlainObject(val) {
  if (val === null || typeof val !== "object" || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

function parseJsonSafe(raw, options) {
  const opts = options || {};
  const maxBytes = typeof opts.maxBytes === "number" ? opts.maxBytes : DEFAULT_MAX_BYTES;
  if (typeof raw !== "string") throw new Error("JSON input must be a string");
  if (Buffer.byteLength(raw, "utf8") > maxBytes) {
    throw new Error(`JSON payload exceeds maximum size (${maxBytes} bytes)`);
  }
  const parsed = JSON.parse(raw, (key, value) => {
    if (FORBIDDEN_KEYS.has(key)) return undefined;
    return value;
  });
  return parsed;
}

module.exports = {
  DEFAULT_MAX_BYTES,
  isPlainObject,
  parseJsonSafe,
};
