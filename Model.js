// Pure helpers for omapgp: gpg argument building, --with-colons key parsing,
// and --status-fd interpretation. No QML imports, so the same file loads in
// the shell and under `node` for tests.
//
// Privacy rules every builder here follows:
//   - message text only ever travels over stdin, never argv or temp files;
//   - dirmngr is disabled, so gpg cannot reach a keyserver or WKD;
//   - keys are never fetched or imported implicitly from messages.

var BASE_ARGS = [
  "--no-options",
  "--batch",
  "--no-tty",
  "--disable-dirmngr",
  "--no-auto-key-retrieve",
  "--no-auto-key-import",
  "--no-symkey-cache",
  "--no-encrypt-to",
  "--no-groups",
  "--max-output", "262144",
  "--output", "-",
  "--display-charset", "utf-8"
]

var MAX_INPUT_BYTES = 64 * 1024
// Upper bound on characters accepted by an editor before the byte check runs,
// so a huge paste can be rejected without measuring every code point first.
var MAX_INPUT_CHARS = 64 * 1024
var MAX_OUTPUT_BYTES = 256 * 1024
var MAX_STATUS_BYTES = 128 * 1024

function gpgArgs(homedir, extra) {
  var args = ["gpg"].concat(BASE_ARGS)
  if (homedir) args.push("--homedir", String(homedir))
  return args.concat(extra || [])
}

function expandHome(path, home) {
  path = String(path || "").trim()
  if (path === "~") return home
  if (path.indexOf("~/") === 0) return home + path.slice(1)
  return path
}

function listKeysArgs(homedir, secret, checkCertifications) {
  var args = ["--with-colons", "--fixed-list-mode"]
  if (!secret && checkCertifications) {
    // Disable the signature cache so the checked records include full issuer fingerprints.
    args.push("--no-sig-cache", "--with-sig-check", "--list-options", "show-sig-expire")
  }
  args.push(secret ? "--list-secret-keys" : "--list-keys")
  return gpgArgs(homedir, args)
}

// Fingerprints are the only key identifiers we hand to gpg. A full 40/64-hex
// fingerprint can't be confused with a user ID, which keeps argv injection-free.
function isFingerprint(value) {
  return typeof value === "string" && /^([0-9A-F]{40}|[0-9A-F]{64})$/.test(value)
}

function encryptArgs(homedir, opts) {
  var recipients = opts.recipients || []
  if (recipients.length === 0 || recipients.some(function(f) { return !isFingerprint(f) })) return null
  var args = ["--armor"]
  if (opts.allowUnverified) args.push("--trust-model", "always")
  args.push("--encrypt")
  if (opts.signer) {
    if (!isFingerprint(opts.signer)) return null
    args.push("--sign", "--local-user", opts.signer)
  }
  for (var i = 0; i < recipients.length; i++) args.push("--recipient", recipients[i])
  return gpgArgs(homedir, args)
}

function clearsignArgs(homedir, signer) {
  if (!isFingerprint(signer)) return null
  return gpgArgs(homedir, ["--armor", "--local-user", signer, "--clearsign"])
}

function decryptArgs(homedir) {
  return gpgArgs(homedir, ["--decrypt"])
}

function importArgs(homedir) {
  return gpgArgs(homedir, ["--import"])
}

function exportArgs(homedir, fpr) {
  if (!isFingerprint(fpr)) return null
  return gpgArgs(homedir, ["--armor", "--export-options", "export-minimal", "--export", fpr])
}

function lsignArgs(homedir, fpr, signer, uid) {
  if (!isFingerprint(fpr) || typeof uid !== "string" || uid === "" || uid.indexOf("\x00") !== -1) return null
  var args = []
  if (signer) {
    if (!isFingerprint(signer)) return null
    args.push("--local-user", signer)
  }
  args.push("--quick-lsign-key", "--", fpr)
  args.push("=" + uid)
  return gpgArgs(homedir, args)
}

// --- key listing ------------------------------------------------------------

function unescapeColon(value) {
  var escapes = { "0": "\0", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v" }
  return String(value || "").replace(/\\(?:x([0-9a-fA-F]{2})|([0bfnrtv]))/g, function(_, hex, escape) {
    return hex ? String.fromCharCode(parseInt(hex, 16)) : escapes[escape]
  })
}

function splitUid(uid) {
  var m = /^(.*?)\s*<([^<>]*)>\s*$/.exec(uid)
  if (m) return { name: m[1].replace(/\s*\([^()]*\)\s*$/, "").trim(), email: m[2].trim() }
  return { name: uid.trim(), email: "" }
}

// Parses `gpg --with-colons --fixed-list-mode --list-keys` output. Secret
// fingerprints come from a separate --list-secret-keys run.
function parseKeys(publicColons, secretColons) {
  var secret = {}
  var lines = String(secretColons || "").split("\n")
  var secretKey = null
  var expectSecretFpr = false
  for (var s = 0; s < lines.length; s++) {
    var f = lines[s].split(":")
    if (f[0] === "sec") {
      secretKey = { canDecrypt: false, canSignSecret: false, canCertify: f[14] !== "#" && (f[11] || "").indexOf("c") !== -1 }
      expectSecretFpr = true
    } else if (f[0] === "fpr" && expectSecretFpr) {
      secret[f[9]] = secretKey
      expectSecretFpr = false
    }
    // Lowercase e/s describe this component. Uppercase E/S on pub/sec can come
    // from a different subkey, whose private material may be missing (#).
    if (secretKey && (f[0] === "sec" || f[0] === "ssb") && f[14] !== "#" &&
        ["r", "e", "i", "d"].indexOf(f[1]) === -1) {
      if ((f[11] || "").indexOf("e") !== -1) secretKey.canDecrypt = true
      if ((f[11] || "").indexOf("s") !== -1) secretKey.canSignSecret = true
    }
  }

  var keys = []
  var current = null
  var currentUid = null
  var certifiers = {}
  var now = Date.now() / 1000
  var expectPrimaryFpr = false
  lines = String(publicColons || "").split("\n")
  for (var i = 0; i < lines.length; i++) {
    var fields = lines[i].split(":")
    var type = fields[0]
    if (type === "pub") {
      currentUid = null
      var caps = fields[11] || ""
      current = {
        fingerprint: "",
        keyId: fields[4] || "",
        validity: fields[1] || "-",
        created: Number(fields[5]) || 0,
        expires: Number(fields[6]) || 0,
        canEncrypt: caps.indexOf("E") !== -1,
        canSign: caps.indexOf("S") !== -1,
        disabled: caps.indexOf("D") !== -1 || fields[1] === "d",
        uids: [],
        hasSecret: false,
        canDecrypt: false,
        canSignSecret: false,
        canCertify: false
      }
      keys.push(current)
      expectPrimaryFpr = true
    } else if (type === "fpr" && current && expectPrimaryFpr) {
      current.fingerprint = fields[9] || ""
      var matchingSecret = secret[current.fingerprint]
      current.hasSecret = !!matchingSecret
      current.canDecrypt = !!matchingSecret && matchingSecret.canDecrypt
      current.canSignSecret = !!matchingSecret && matchingSecret.canSignSecret
      current.canCertify = !!matchingSecret && matchingSecret.canCertify
      if (current.canCertify && isFingerprint(current.fingerprint)) certifiers[current.fingerprint] = current
      expectPrimaryFpr = false
    } else if (type === "sub" || type === "uat") {
      currentUid = null
      expectPrimaryFpr = false
    } else if (type === "uid" && current) {
      currentUid = null
      var validity = fields[1] || "-"
      if (validity === "r") continue
      var uidText = unescapeColon(fields[9])
      currentUid = { text: uidText, displayText: displayIdentity(uidText), validity: validity, certifications: {} }
      current.uids.push(currentUid)
    } else if (currentUid && (type === "sig" || type === "rev") && fields[1] === "!") {
      var issuer = fields[12]
      if (!isFingerprint(issuer) || !secret[issuer] || issuer === current.fingerprint) continue
      var sigClass = fields[10] || ""
      var created = Number(fields[5])
      if (!(created > 0 && created <= now)) continue
      var cert = currentUid.certifications[issuer] || { signed: 0, revoked: 0 }
      if (type === "rev" && /^30[lx](,|$)/.test(sigClass)) {
        cert.revoked = Math.max(cert.revoked, created)
      } else if (type === "sig" && /^1[0-3][lx](,|$)/.test(sigClass) && (!fields[6] || Number(fields[6]) > now)) {
        cert.signed = Math.max(cert.signed, created)
      }
      currentUid.certifications[issuer] = cert
    }
  }

  var result = []
  for (var k = 0; k < keys.length; k++) {
    var key = keys[k]
    if (!isFingerprint(key.fingerprint)) continue
    var primaryObj = null
    for (var p = 0; p < key.uids.length; p++) {
      if (key.uids[p].validity !== "e") { primaryObj = key.uids[p]; break }
    }
    if (!primaryObj && key.uids.length > 0) primaryObj = key.uids[0]
    var primary = primaryObj ? primaryObj.text : ""
    var parts = splitUid(primary)
    // Use the exact UID for certification and the sanitized form for display.
    key.uid = primary
    key.displayUid = displayIdentity(primary)
    key.uidValidity = primaryObj ? primaryObj.validity : "-"
    key.name = parts.name || "(no name)"
    key.email = parts.email
    key.label = displayIdentity(parts.email ? key.name + " <" + key.email + ">" : key.name)
    key.revoked = key.validity === "r"
    key.expired = key.validity === "e"
    key.invalid = key.validity === "i"
    key.usable = !key.revoked && !key.expired && !key.disabled && !key.invalid
    for (var u = 0; u < key.uids.length; u++) {
      var uid = key.uids[u]
      // A good certification from a personal key is evidence about this
      // identity even if the certifier is not an ultimate trust anchor.
      uid.locallyVerified = key.usable && ["e", "i", "d"].indexOf(uid.validity) === -1 &&
        Object.keys(uid.certifications).some(function(fpr) {
          var cert = uid.certifications[fpr]
          var certifier = certifiers[fpr]
          return cert.signed > cert.revoked && certifier && !certifier.disabled &&
            ["r", "e", "i", "d"].indexOf(certifier.validity) === -1
        })
      uid.verified = key.usable && (isTrustedValidity(uid.validity) || uid.locallyVerified)
      delete uid.certifications
    }
    var trustedByGpg = isTrustedValidity(key.uidValidity)
    key.locallyVerified = !trustedByGpg && !!primaryObj && primaryObj.locallyVerified
    key.verified = key.usable && (trustedByGpg || key.locallyVerified)
    result.push(key)
  }
  result.sort(function(a, b) {
    if (a.hasSecret !== b.hasSecret) return a.hasSecret ? -1 : 1
    return a.label.toLowerCase() < b.label.toLowerCase() ? -1 : (a.label.toLowerCase() > b.label.toLowerCase() ? 1 : 0)
  })
  return result
}

function isTrustedValidity(validity) {
  return validity === "f" || validity === "u"
}

function keyVerificationLabel(key) {
  if (!key) return "unverified"
  if (key.revoked) return "revoked"
  if (key.expired) return "expired"
  if (key.disabled) return "disabled"
  if (key.invalid) return "invalid"
  return key.locallyVerified ? "verified locally" : validityLabel(key.uidValidity)
}

function validityLabel(validity) {
  switch (validity) {
  case "u": return "ultimately trusted"
  case "f": return "verified"
  case "m": return "marginally trusted"
  case "n": return "not trusted"
  case "e": return "expired"
  case "r": return "revoked"
  case "d": return "disabled"
  case "i": return "invalid"
  default: return "unverified"
  }
}

function formatDate(unixSeconds) {
  var ts = Number(unixSeconds) || 0
  if (!(ts > 0)) return ""
  var d = new Date(ts * 1000)
  if (isNaN(d.getTime())) return ""
  var pad = function(n) { return n < 10 ? "0" + n : String(n) }
  return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate())
}

function keyExpiryLabel(key) {
  if (!key || !(key.expires > 0)) return ""
  var date = formatDate(key.expires)
  if (!date) return ""
  return key.expired ? "expired " + date : "expires " + date
}

function formatFingerprint(fpr) {
  fpr = String(fpr || "")
  var groups = []
  for (var i = 0; i < fpr.length; i += 4) groups.push(fpr.slice(i, i + 4))
  if (groups.length === 10) return groups.slice(0, 5).join(" ") + "  " + groups.slice(5).join(" ")
  return groups.join(" ")
}

function compareFingerprint(input, fingerprint) {
  var compact = String(input || "").replace(/\s/g, "")
  if (!compact) return "empty"
  if (compact.length !== fingerprint.length || !/^[0-9a-fA-F]+$/.test(compact)) return "incomplete"
  return compact.toUpperCase() === fingerprint ? "match" : "mismatch"
}

function shortFingerprint(fpr) {
  fpr = String(fpr || "")
  return formatFingerprint(fpr.slice(-16))
}

function keyLabel(key) {
  if (!key) return ""
  if (typeof key.label === "string" && key.label !== "") return key.label
  var name = displayIdentity(key.name)
  var email = displayIdentity(key.email)
  return email ? name + " <" + email + ">" : name
}

// Key names come from whoever made the key. Escape anything that could act as
// a line break, reverse or hide text, or split a single-line identity label.
// Line/paragraph separators count as whitespace here because Qt renders them
// as real line breaks, so a pasted-in name could otherwise grow a fake line.
function displayIdentity(value) {
  return String(value || "")
    .replace(/[\u0009-\u000d\u0085\u2028\u2029]/g, " ")
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\u061c\u00ad\ufeff]/g, function(c) {
      return "\\u" + ("0000" + c.charCodeAt(0).toString(16)).slice(-4)
    })
    .replace(/ {2,}/g, " ")
    .trim()
}

function statusUid(value) {
  try { return decodeURIComponent(String(value || "")) }
  catch (e) { return null }
}

function findKey(keys, fprOrKeyId) {
  var id = String(fprOrKeyId || "").toUpperCase()
  if (!id) return null
  var fullFingerprint = isFingerprint(id)
  for (var i = 0; i < keys.length; i++) {
    var fpr = keys[i].fingerprint
    if (fpr === id) return keys[i]
    if (!fullFingerprint && (keys[i].keyId === id || (id.length >= 16 && fpr.slice(-id.length) === id))) return keys[i]
  }
  return null
}

function encryptionKeys(keys) {
  return keys.filter(function(k) { return k.usable && k.canEncrypt })
}

function personalEncryptionKeys(keys) {
  return encryptionKeys(keys).filter(function(k) { return k.canDecrypt })
}

function signingKeys(keys) {
  return keys.filter(function(k) { return k.usable && k.canSign && k.canSignSecret })
}

function certificationKeys(keys) {
  return keys.filter(function(k) { return k.usable && k.canCertify })
}

// --- input classification ---------------------------------------------------

function messageKind(text) {
  text = String(text || "")
  if (/^-----BEGIN PGP MESSAGE-----\r?$/m.test(text)) return "message"
  if (/^-----BEGIN PGP SIGNED MESSAGE-----\r?$/m.test(text)) return "signed"
  if (/^-----BEGIN PGP PUBLIC KEY BLOCK-----\r?$/m.test(text)) return "public-key"
  if (/^-----BEGIN PGP PRIVATE KEY BLOCK-----\r?$/m.test(text)) return "private-key"
  if (/^-----BEGIN PGP SIGNATURE-----\r?$/m.test(text)) return "detached-signature"
  return text.trim() === "" ? "empty" : "unknown"
}

function inputTooLarge(text) {
  return utf8Length(text) > MAX_INPUT_BYTES
}

function utf8Length(text) {
  text = String(text || "")
  var bytes = 0
  for (var i = 0; i < text.length; i++) {
    var c = text.charCodeAt(i)
    if (c < 128) bytes++
    else if (c < 2048) bytes += 2
    else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < text.length &&
             text.charCodeAt(i + 1) >= 0xDC00 && text.charCodeAt(i + 1) <= 0xDFFF) { bytes += 4; i++ }
    else bytes += 3
  }
  return bytes
}

function workerFailure(result) {
  switch (result.errorCode) {
  case "input-limit": return "Input is too large (maximum 64 KiB of UTF-8 text)."
  case "output-limit": return "Output is too large; the operation was stopped safely."
  case "status-limit": return "GnuPG returned too much diagnostic data; the operation was stopped."
  case "timeout": return "The operation timed out. Please try again."
  case "cancelled": return "The operation was cancelled."
  case "agent-unavailable": return "GnuPG's passphrase agent could not be started. Check your GnuPG agent configuration."
  case "homedir": return "The GnuPG home folder setting must be an absolute path, for example ~/.gnupg."
  case "": case undefined: return ""
  default: return "The isolated worker could not complete the operation."
  }
}

function gpgErrorMessage(status, context) {
  var list = status || []
  for (var i = 0; i < list.length; i++) {
    if (list[i].keyword !== "ERROR" && list[i].keyword !== "FAILURE") continue
    // libgpg-error packs the source above the low 16 bits of the error code.
    switch (Number(list[i].args[1]) & 0xffff) {
    case 11: return "GnuPG could not unlock your private key with that passphrase. Try again."
    case 16: case 27: case 37:
      if (context === "verify") return "GnuPG could not find that exact identity on the contact’s key. Refresh Keys and try again."
      break
    case 17: case 54: case 125:
      return context === "verify"
        ? "GnuPG could not use your private primary key to certify this contact. Check that it is available and that your security key is connected if you use one."
        : "GnuPG could not use your private key. Check that it is available and that your security key is connected if you use one."
    case 85: case 86: return "GnuPG could not open its passphrase prompt. Check your pinentry configuration and try again."
    case 99: case 198:
      return context === "verify"
        ? "The GnuPG passphrase prompt was cancelled. Try again to verify this contact."
        : "The GnuPG passphrase prompt was cancelled."
    }
  }
  return ""
}

function verificationFailure(result) {
  var workerError = workerFailure(result)
  if (workerError) return workerError
  return gpgErrorMessage(result.status, "verify") ||
    "GnuPG could not certify this contact’s identity. Refresh Keys and try again."
}

function writeSucceeded(result, signed, encrypted) {
  if (result.exitCode !== 0 || result.errorCode) return false
  if (encrypted && !hasStatus(result.status, "END_ENCRYPTION")) return false
  if (signed && !hasStatus(result.status, "SIG_CREATED")) return false
  return result.stdout.indexOf(encrypted ? "-----BEGIN PGP MESSAGE-----" : "-----BEGIN PGP SIGNED MESSAGE-----") === 0
}

// --- status-fd parsing ------------------------------------------------------

function parseStatusLine(line) {
  var m = /^\[GNUPG:\] (\S+)(?: (.*))?$/.exec(String(line || "").replace(/\r$/, ""))
  if (!m) return null
  return { keyword: m[1], args: m[2] === undefined ? [] : m[2].split(" "), rest: m[2] || "" }
}

function parseStatus(lines) {
  var out = []
  for (var i = 0; i < lines.length; i++) {
    var parsed = parseStatusLine(lines[i])
    if (parsed) out.push(parsed)
  }
  return out
}

var TRUST_LABELS = {
  TRUST_ULTIMATE: "your key",
  TRUST_FULLY: "verified",
  TRUST_MARGINAL: "marginally trusted",
  TRUST_NEVER: "not trusted",
  TRUST_UNDEFINED: "unverified"
}

// Summarizes the status of a `gpg --decrypt` run, which also covers
// clearsigned and inline-signed messages.
function decryptSummary(status, exitCode) {
  var s = {
    encrypted: false,
    decrypted: false,
    decryptFailed: false,
    noSecretKey: false,
    integrityOk: false,
    failed: false,
    nonExitFailure: false,
    gpgError: false,
    plaintextIncomplete: false,
    recipients: [],
    signatures: [],
    error: "",
    warnings: []
  }
  var sig = null
  var missingSecret = []
  for (var i = 0; i < status.length; i++) {
    var st = status[i]
    var a = st.args
    switch (st.keyword) {
    case "ENC_TO": s.encrypted = true; s.recipients.push(a[0]); break
    case "BEGIN_DECRYPTION": s.encrypted = true; break
    case "DECRYPTION_OKAY": s.decrypted = true; break
    case "DECRYPTION_FAILED": s.decryptFailed = true; break
    case "NO_SECKEY": missingSecret.push(a[0]); break
    case "GOODMDC": s.integrityOk = true; break
    case "DECRYPTION_INFO": if (a[2] && a[2] !== "0") s.integrityOk = true; break
    case "NEWSIG": sig = { state: "unknown", keyId: "", fingerprint: "", uid: "", trust: "", created: 0 }; s.signatures.push(sig); break
    case "GOODSIG":
    case "EXPSIG":
    case "EXPKEYSIG":
    case "REVKEYSIG":
    case "BADSIG":
      if (!sig) { sig = { state: "unknown", keyId: "", fingerprint: "", uid: "", trust: "", created: 0 }; s.signatures.push(sig) }
      sig.state = { GOODSIG: "good", EXPSIG: "expired-signature", EXPKEYSIG: "expired-key", REVKEYSIG: "revoked-key", BADSIG: "bad" }[st.keyword]
      sig.keyId = a[0] || ""
      sig.uid = st.rest.slice((a[0] || "").length + 1)
      break
    case "ERRSIG":
      if (!sig) { sig = { state: "unknown", keyId: "", fingerprint: "", uid: "", trust: "", created: 0 }; s.signatures.push(sig) }
      sig.state = a[5] === "9" ? "missing-key" : "error"
      sig.keyId = a[0] || ""
      sig.created = Number(a[4]) || 0
      if (isFingerprint(a[6])) sig.fingerprint = a[6]
      break
    case "VALIDSIG":
      if (sig) {
        sig.valid = true
        sig.fingerprint = isFingerprint(a[9]) ? a[9] : a[0]
        sig.created = Number(a[2]) || 0
      }
      break
    case "TRUST_ULTIMATE":
    case "TRUST_FULLY":
    case "TRUST_MARGINAL":
    case "TRUST_NEVER":
    case "TRUST_UNDEFINED":
      if (sig) sig.trust = TRUST_LABELS[st.keyword]
      break
    case "NODATA": s.error = "No PGP data found in the text."; break
    case "UNEXPECTED": s.error = "The PGP data is malformed."; break
    case "BADARMOR": s.error = "The PGP armor is damaged."; break
    case "FAILURE":
      s.failed = true
      if (a[0] !== "gpg-exit") s.nonExitFailure = true
      break
    case "ERROR":
      if (st.rest.indexOf("decryption.early_plaintext") === 0 ||
          st.rest.indexOf("proc_pkt") === 0) s.plaintextIncomplete = true
      else s.gpgError = true
      break
    }
  }
  for (var j = 0; j < s.signatures.length; j++) {
    if (s.signatures[j].state === "good" && !s.signatures[j].valid) s.signatures[j].state = "error"
  }
  if (s.encrypted && !s.decrypted) {
    s.decryptFailed = true
    if (missingSecret.length > 0 && missingSecret.length >= s.recipients.length) s.noSecretKey = true
  }
  if (s.encrypted && s.decrypted && !s.integrityOk) {
    s.decrypted = false
    s.decryptFailed = true
    s.error = "Integrity check failed; the message may have been altered."
  }
  if (!s.error && s.decryptFailed)
    s.error = s.noSecretKey ? "None of your secret keys can decrypt this message."
      : (gpgErrorMessage(status, "decrypt") || "Decryption failed or was cancelled.")
  if (!s.error && !s.encrypted && s.signatures.length === 0 && exitCode !== 0)
    s.error = "gpg could not read this text."
  // gpg can exit abnormally after emitting usable text, for example when extra
  // data follows a valid block. Report it rather than a silent success, but
  // keep text that was genuinely decrypted or signed visible. Expected non-zero
  // exits from a missing/bad/expired signature are already reported on the
  // signature line unless GnuPG also raised a processing error.
  var usable = s.decrypted || s.signatures.length > 0
  var hasSignatureProblem = s.signatures.some(function(item) { return item.state !== "good" })
  if (!s.error && !s.decryptFailed && !usable && (s.failed || exitCode !== 0))
    s.error = "GnuPG reported an error while processing this text."
  if (s.plaintextIncomplete) s.warnings.push("The text contained extra data that GnuPG could not process and did not show.")
  else if (s.gpgError && !s.error) s.warnings.push("GnuPG reported an error; part of the message may be missing.")
  else if ((exitCode !== 0 || s.nonExitFailure) && !s.error && !s.decryptFailed && (s.nonExitFailure || !hasSignatureProblem))
    s.warnings.push("GnuPG exited with an error after showing this text; part of the message may be missing.")
  return s
}

function recipientSummary(recipients, keys) {
  var list = recipients || []
  if (list.length === 0) return ""
  var seen = {}
  var names = []
  for (var i = 0; i < list.length; i++) {
    var id = String(list[i] || "").toUpperCase()
    if (!id || seen[id]) continue
    seen[id] = true
    if (/^0+$/.test(id)) {
      names.push("a hidden recipient")
      continue
    }
    var key = findKey(keys || [], id)
    names.push(key ? keyLabel(key) + " (" + shortFingerprint(key.fingerprint) + ")" : "key " + shortFingerprint(id))
  }
  return names.join(", ")
}

function signatureMeta(sig) {
  if (!sig || !(sig.created > 0)) return ""
  var date = formatDate(sig.created)
  return date ? "Signed " + date : ""
}

function signatureText(sig, keys) {
  var key = findKey(keys || [], sig.fingerprint || sig.keyId)
  var who = displayIdentity(statusUid(sig.uid) || sig.uid || (key ? keyLabel(key) : "") || ("key " + shortFingerprint(sig.fingerprint || sig.keyId)))
  var fingerprint = sig.fingerprint ? "\nFingerprint: " + formatFingerprint(sig.fingerprint) : ""
  switch (sig.state) {
  case "good": return "Good signature from " + who + (signatureIdentity(sig, keys) ? " (verified identity)" : " (identity not verified)") + fingerprint
  case "bad": return "BAD signature claiming to be from " + who + ". Do not trust this message."
  case "expired-signature": return "Signature from " + who + " has expired"
  case "expired-key": return "Good signature from " + who + ", but the key has expired"
  case "revoked-key": return "Signature from " + who + ", but the key was revoked"
  case "missing-key": return "Signed by " + shortFingerprint(sig.fingerprint || sig.keyId) + ", a key you have not imported"
  default: return "The signature could not be checked"
  }
}

// "good" | "warn" | "bad" — drives the colour of the signature line.
function signatureIdentity(sig, keys) {
  if (sig.state !== "good" || !sig.valid || !isFingerprint(sig.fingerprint)) return false
  // GOODSIG uses percent encoding, unlike the C escapes in --with-colons.
  // Decoding both formats would let a literal "\\x3a" impersonate a colon.
  var uid = statusUid(sig.uid)
  return uid !== null && isVerifiedUid(findKey(keys || [], sig.fingerprint), uid)
}

function isVerifiedUid(key, uid) {
  if (!key || !key.usable || !uid) return false
  for (var i = 0; i < key.uids.length; i++) {
    if (key.uids[i].text === uid && (isTrustedValidity(key.uids[i].validity) || key.uids[i].locallyVerified)) return true
  }
  return false
}

function signatureTone(sig, keys) {
  if (sig.state === "bad" || sig.state === "revoked-key") return "bad"
  if (signatureIdentity(sig, keys)) return "good"
  return "warn"
}

function encryptFailure(status) {
  var invalid = []
  var noSigner = false
  for (var i = 0; i < status.length; i++) {
    var st = status[i]
    if (st.keyword === "INV_RECP") invalid.push({ reason: st.args[0], who: st.args[1] || "" })
    if (st.keyword === "INV_SGNR" || st.keyword === "NO_SGNR") noSigner = true
  }
  if (invalid.length > 0) {
    var untrusted = invalid.filter(function(r) { return r.reason === "10" })
    if (untrusted.length === invalid.length)
      return { untrusted: untrusted.map(function(r) { return r.who }), message: "Some recipients are not verified." }
    return { untrusted: [], message: "A recipient key is unusable (expired, revoked, or cannot encrypt)." }
  }
  if (noSigner) return { untrusted: [], message: "The signing key is unusable." }
  return { untrusted: [], message: gpgErrorMessage(status, "sign") || "gpg could not complete the operation or it was cancelled." }
}

function importSummary(status) {
  var res = null
  var fingerprints = []
  for (var i = 0; i < status.length; i++) {
    var st = status[i]
    if (st.keyword === "IMPORT_OK" && isFingerprint(st.args[1]) && fingerprints.indexOf(st.args[1]) === -1)
      fingerprints.push(st.args[1])
    if (st.keyword === "IMPORT_RES") {
      var n = st.args.map(Number)
      res = { considered: n[0] || 0, noUserId: n[1] || 0, imported: n[2] || 0, unchanged: n[4] || 0,
              newUids: n[5] || 0, newSubkeys: n[6] || 0, newSigs: n[7] || 0, revocations: n[8] || 0,
              secretRead: n[9] || 0, secretImported: n[10] || 0, secretUnchanged: n[11] || 0,
              skippedNew: n[12] || 0, notImported: n[13] || 0, skippedV3: n[14] || 0 }
    }
  }
  if (!res || res.considered === 0) return { ok: false, fingerprints: [], message: gpgErrorMessage(status, "import") || "No keys found in the text." }
  var parts = []
  if (res.imported) parts.push(res.imported + (res.imported === 1 ? " key imported" : " keys imported"))
  if (res.secretImported) parts.push(res.secretImported + " secret " + (res.secretImported === 1 ? "key" : "keys") + " imported")
  var updates = res.newUids + res.newSubkeys + res.newSigs + res.revocations
  if (updates) parts.push(updates + (updates === 1 ? " update" : " updates") + " to existing keys")
  if (res.unchanged && !res.imported && !res.secretImported && !updates && !res.notImported) parts.push("already in your keyring")
  if (res.notImported) parts.push(res.notImported + " secret " + (res.notImported === 1 ? "key" : "keys") + " not imported")
  if (res.noUserId) parts.push(res.noUserId + " missing user ID")
  if (res.skippedNew) parts.push(res.skippedNew + " skipped")
  if (res.skippedV3) parts.push(res.skippedV3 + " unsupported v3 " + (res.skippedV3 === 1 ? "key" : "keys") + " skipped")
  var failed = res.notImported + res.noUserId + res.skippedNew + res.skippedV3
  var ok = res.notImported === 0 && failed < res.considered
  var gpgError = !ok ? gpgErrorMessage(status, "import") : ""
  var detail = parts.join(", ") || "Nothing changed"
  return { ok: ok, fingerprints: fingerprints, message: gpgError ? detail + ". " + gpgError : detail }
}

function hasStatus(status, keyword) {
  for (var i = 0; i < status.length; i++) if (status[i].keyword === keyword) return true
  return false
}

if (typeof module !== "undefined") {
  module.exports = {
    BASE_ARGS: BASE_ARGS,
    MAX_INPUT_CHARS: MAX_INPUT_CHARS,
    MAX_INPUT_BYTES: MAX_INPUT_BYTES,
    MAX_OUTPUT_BYTES: MAX_OUTPUT_BYTES,
    MAX_STATUS_BYTES: MAX_STATUS_BYTES,
    gpgArgs: gpgArgs,
    expandHome: expandHome,
    listKeysArgs: listKeysArgs,
    isFingerprint: isFingerprint,
    encryptArgs: encryptArgs,
    clearsignArgs: clearsignArgs,
    decryptArgs: decryptArgs,
    importArgs: importArgs,
    exportArgs: exportArgs,
    lsignArgs: lsignArgs,
    displayIdentity: displayIdentity,
    parseKeys: parseKeys,
    validityLabel: validityLabel,
    keyVerificationLabel: keyVerificationLabel,
    formatDate: formatDate,
    keyExpiryLabel: keyExpiryLabel,
    formatFingerprint: formatFingerprint,
    compareFingerprint: compareFingerprint,
    shortFingerprint: shortFingerprint,
    keyLabel: keyLabel,
    findKey: findKey,
    encryptionKeys: encryptionKeys,
    personalEncryptionKeys: personalEncryptionKeys,
    signingKeys: signingKeys,
    certificationKeys: certificationKeys,
    messageKind: messageKind,
    inputTooLarge: inputTooLarge,
    utf8Length: utf8Length,
    workerFailure: workerFailure,
    gpgErrorMessage: gpgErrorMessage,
    verificationFailure: verificationFailure,
    writeSucceeded: writeSucceeded,
    parseStatusLine: parseStatusLine,
    parseStatus: parseStatus,
    decryptSummary: decryptSummary,
    recipientSummary: recipientSummary,
    signatureText: signatureText,
    signatureMeta: signatureMeta,
    signatureTone: signatureTone,
    signatureIdentity: signatureIdentity,
    isVerifiedUid: isVerifiedUid,
    encryptFailure: encryptFailure,
    importSummary: importSummary,
    hasStatus: hasStatus
  }
}
