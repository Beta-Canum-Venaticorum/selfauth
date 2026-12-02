#!/usr/bin/env node
"use strict";

/*
  CC0 Public domain, 2026 Quinn (quinn@venaticorum.name)

  From: https://venaticorum.name/creations/selfauth.html
  Alt1: https://codeberg.org/BetaCanumVenaticorum/selfauth
  Alt2: https://github.com/Beta-Canum-Venaticorum/selfauth

  Donate: https://venaticorum.name/donate
*/

async function selfAuthTOTPv0dot1() {
  const v = "0.2";

  const crypto = require("crypto");
  const fs = require("fs");
  const path = require("path");
  const readline = require("readline");

  const __baseDir = path.join(require("os").homedir(), ".config", "selfAuth");

  const selfFileName = "selfauth.js";

  const SETTINGS_FILE = path.join(__baseDir, "s.config");
  const PERIOD = 30;
  const DIGITS = 6;

  const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

  const randRunningID = Date.now();

  if (!fs.existsSync(__baseDir)) {
    fs.mkdirSync(__baseDir, { recursive: true });
  }

  function migrate(oldV, newV, config) {
    if (oldV == newV) {
      return config;
    }
    if (oldV.match(/^(\d+)\.\d+/)[1] == newV.match(/^(\d+)\.\d+/)[1]) {
      config.version = newV;

      console.log(config.sfilepath);

      let accData = fs.existsSync(config.sfilepath)
        ? fs.readFileSync(config.sfilepath, "utf8")
        : [];

      config.sfilepath = path.join(__baseDir, newV, ".totp-accounts.json");
      config.sfiledir = path.join(__baseDir, newV);

      if (!fs.existsSync(config.sfiledir)) {
        fs.mkdirSync(config.sfiledir, { recursive: true });
      }
      fs.writeFileSync(config.sfilepath, String(accData), null, 2, {
        mode: 0o600,
      });
      console.log(config);

      return config;
    }
    return false;
  }
  function config() {
    let config;
    if (!fs.existsSync(SETTINGS_FILE)) {
      config = {
        version: v,
        sfiledir: path.join(__baseDir, v),
        sfilepath: path.join(__baseDir, v, ".totp-accounts.json"),
        configpath: SETTINGS_FILE,
      };
      fs.writeFileSync(SETTINGS_FILE, JSON.stringify(config, null, 2), {
        mode: 0o600,
      });
    } else {
      config = JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf8"));
      config.version = config.version ? config.version : v;
      config.sfiledir = config.sfiledir
        ? config.sfiledir
        : path.join(__baseDir, v);
      config.sfilepath = config.sfilepath
        ? config.sfilepath
        : path.join(__baseDir, v, ".totp-accounts.json");
      config.configpath = config.configpath ? config.configpath : SETTINGS_FILE;
    }
    if (config.version != v) {
      config = migrate(config.version, v, config);
    }
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(config, null, 2), {
      mode: 0o600,
    });
    if (!fs.existsSync(__baseDir)) {
      fs.mkdirSync(__baseDir, v, { recursive: true });
    }
    return config;
  }
  function displayConfig() {
    console.log(
      `Configuration info:\n
   Version:       ${config().version}
   Config Path:   ${SETTINGS_FILE}
   Codes Dir:    ${config().sfiledir}
   Codes Path:    ${config().sfilepath}`,
    );
  }

  const STORE_FILE = config().sfilepath;

  const vanity = `selfAuth v${config().version}`;

  function base32Decode(input) {
    const clean = input.replace(/[\s=-]/g, "").toUpperCase();
    const bytes = [];
    let value = 0;
    let bits = 0;

    for (const ch of clean) {
      const idx = BASE32_ALPHABET.indexOf(ch);
      if (idx === -1) throw new Error(`Invalid base32 character: "${ch}"`);
      value = ((value << 5) | idx) & 0xffff;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        bytes.push((value >>> bits) & 0xff);
      }
    }
    return Buffer.from(bytes);
  }
  function generateTOTP(account, timeMs = Date.now()) {
    const { secret, algorithm = "SHA1", digits = 6, period = 30 } = account;
    const counter = Math.floor(timeMs / 1000 / period);

    const counterBuf = Buffer.alloc(8);
    counterBuf.writeBigUInt64BE(BigInt(counter));

    const hmac = crypto
      .createHmac(
        algorithm.toLowerCase().replace("-", ""),
        base32Decode(secret),
      )
      .update(counterBuf)
      .digest();

    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary =
      ((hmac[offset] & 0x7f) << 24) |
      (hmac[offset + 1] << 16) |
      (hmac[offset + 2] << 8) |
      hmac[offset + 3];

    return String(binary % 10 ** digits).padStart(digits, "0");
  }
  function secondsRemaining(period = 30, timeMs = Date.now()) {
    return period - (Math.floor(timeMs / 1000) % period);
  }
  function parseOtpauth(uri) {
    const url = new URL(uri);
    if (url.protocol !== "otpauth:" || url.host !== "totp") {
      throw new Error("Only otpauth://totp URIs are supported.");
    }
    const secret = url.searchParams.get("secret");
    if (!secret) throw new Error("URI has no secret.");

    return {
      label: decodeURIComponent(url.pathname.slice(1)),
      issuer: url.searchParams.get("issuer") || "",
      secret: secret.replace(/\s/g, "").toUpperCase(),
      algorithm: (url.searchParams.get("algorithm") || "SHA1").toUpperCase(),
      digits: parseInt(url.searchParams.get("digits") || "6", 10),
      period: parseInt(url.searchParams.get("period") || "30", 10),
    };
  }

  let PASSWORD = null;
  let PLAINTEXT = false;
  function deriveKey(password, salt) {
    return crypto.scryptSync(password, salt, 32, {
      N: 2 ** 15,
      r: 8,
      p: 1,
      maxmem: 64 * 1024 * 1024,
    });
  }
  function encryptData(plaintext, password) {
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv(
      "aes-256-gcm",
      deriveKey(password, salt),
      iv,
    );
    const data = Buffer.concat([
      cipher.update(plaintext, "utf8"),
      cipher.final(),
    ]);
    return JSON.stringify(
      {
        v: 1,
        salt: salt.toString("base64"),
        iv: iv.toString("base64"),
        tag: cipher.getAuthTag().toString("base64"),
        data: data.toString("base64"),
      },
      null,
      2,
    );
  }
  function decryptData(fileText, password) {
    const env = JSON.parse(fileText);
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      deriveKey(password, Buffer.from(env.salt, "base64")),
      Buffer.from(env.iv, "base64"),
    );
    decipher.setAuthTag(Buffer.from(env.tag, "base64"));
    return Buffer.concat([
      decipher.update(Buffer.from(env.data, "base64")),
      decipher.final(),
    ]).toString("utf8");
  }
  function askPassword(prompt) {
    return new Promise((resolve) => {
      let muted = false;
      const rl = readline.createInterface({
        input: process.stdin,
        output: process.stdout,
        terminal: true,
      });
      rl._writeToOutput = (s) => {
        if (!muted) process.stdout.write(s);
      };
      rl.question(prompt, (answer) => {
        rl.close();
        process.stdout.write("\n");
        resolve(answer);
      });
      muted = true;
    });
  }
  async function askNewPassword() {
    const pw = await askPassword("New Password: ");
    const confirm = await askPassword("Confirm New Password: ");
    if (!pw || pw !== confirm) {
      console.error("Error");
      process.exit(1);
    }
    return pw;
  }
  async function unlock() {
    if (!fs.existsSync(STORE_FILE)) {
      PASSWORD = await askNewPassword();
      saveAccounts([]);
      return;
    }

    const raw = fs.readFileSync(STORE_FILE, "utf8");
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      console.error("File is corrupted.");
      process.exit(1);
    }

    if (Array.isArray(parsed)) {
      PLAINTEXT = true;
      console.warn("Warning: Accounts are stored in plaintext.");
      return;
    }

    const pw = await askPassword("Password: ");
    try {
      decryptData(raw, pw);
      PASSWORD = pw;
    } catch {
      console.error("Error reading file using password.");
      process.exit(1);
    }
  }

  function loadAccounts() {
    if (!fs.existsSync(STORE_FILE)) return [];
    const raw = fs.readFileSync(STORE_FILE, "utf8");
    return JSON.parse(PLAINTEXT ? raw : decryptData(raw, PASSWORD));
  }
  function saveAccounts(accounts) {
    const json = JSON.stringify(accounts, null, 2);
    if (!fs.existsSync(config().sfiledir)) {
      fs.mkdirSync(config().sfiledir, { recursive: true });
    }
    fs.writeFileSync(
      STORE_FILE,
      PLAINTEXT ? json : encryptData(json, PASSWORD),
      {
        mode: 0o600,
      },
    );
  }
  function ask(question) {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
    });
    return new Promise((resolve) =>
      rl.question(question, (answer) => {
        rl.close();
        resolve(answer.trim());
      }),
    );
  }
  async function addAccount(name, secret, length, period, algorithm) {
    name = name ? name : await ask("Account name: ");
    secret = secret ? secret : await ask("Secret key (base32): ");
    length = length ? length : await ask("Number of digits: ");
    period = period
      ? period
      : await ask("Length of period (s) (recommended 30/60): ");
    algorithm = algorithm
      ? algorithm
      : await ask("Algorithm (SHA1/SHA256/SHA612): ");
    if (!secret) {
      console.error("Secret are required.");
      process.exit(1);
    }
    if (!name) {
      name = `Account ${secret.slice(0, 5)}`;
      console.error(
        `Warning: Name empty, using name \"Account ${secret.slice(0, 5)}\".`,
      );
    }

    const account = {
      name,
      secret: secret.replace(/\s/g, "").toUpperCase(),
      digits: length || 6,
      period: period || 30,
      algorithm: algorithm || "SHA1",
    };
    try {
      generateTOTP(account);
    } catch (err) {
      console.error(err.message);
      process.exit(1);
    }

    const accounts = loadAccounts();
    if (accounts.some((a) => a.name === name)) {
      console.error(`An account named "${name}" already exists.`);
      process.exit(1);
    }
    accounts.push(account);
    saveAccounts(accounts);
    console.log(`Added "${name}".`);
  }
  function removeAccount(name) {
    const accounts = loadAccounts();
    const remaining = accounts.filter((a) => a.name !== name);
    if (remaining.length === accounts.length) {
      console.error(`No account named "${name}".`);
      process.exit(1);
    }
    saveAccounts(remaining);
    console.log(`Removed "${name}".`);
  }
  function importFile(file) {
    const data = JSON.parse(fs.readFileSync(file, "utf8"));
    const entries = data.entries || [];
    const accounts = loadAccounts();
    const existing = new Set(accounts.map((a) => a.name));
    let added = 0;
    let skipped = 0;

    for (const entry of entries) {
      if (entry.content?.entry_type !== "Totp") {
        skipped++;
        continue;
      }
      try {
        const parsed = parseOtpauth(entry.content.uri);
        const name =
          parsed.issuer && !parsed.label.includes(parsed.issuer)
            ? `${parsed.issuer}: ${parsed.label}`
            : parsed.label;

        if (existing.has(name)) {
          skipped++;
          continue;
        }

        const account = {
          name,
          secret: parsed.secret,
          algorithm: parsed.algorithm,
          digits: parsed.digits,
          period: parsed.period,
        };
        generateTOTP(account);
        accounts.push(account);
        existing.add(name);
        added++;
      } catch (err) {
        console.error(`Skipped "${entry.content?.name}": ${err.message}`);
        skipped++;
      }
    }

    saveAccounts(accounts);
    console.log(`Imported ${added} account(s), skipped ${skipped}.`);
  }
  function formatCode(code) {
    const half = Math.floor(code.length / 2);
    return `${code.slice(0, half)}-${code.slice(half)}`;
  }
  function renderAccounts(accounts) {
    let minPeriod = 99;
    const rows = accounts.map((a) => ({
      name: a.name,
      code: formatCode(generateTOTP(a)),
      period: a.period,
    }));
    const nameWidth = Math.max(...rows.map((r) => r.name.length));
    const codeWidth = Math.max(...rows.map((r) => r.code.length));
    for (const r of rows) {
      console.log(
        `\t${r.name.padEnd(nameWidth)}   ${r.code.padEnd(codeWidth)}`,
      );
      minPeriod = Math.min(minPeriod, r.period);
    }
    console.log(secondsRemaining(minPeriod) + "s left");
  }
  function showOnce() {
    const accounts = loadAccounts();
    if (accounts.length === 0) {
      console.log("No accounts yet.");
      return;
    }
    renderAccounts(accounts);
  }
  function runLive() {
    const render = (accounts = loadAccounts()) => {
      console.clear();
      console.log(`${vanity}\n`);
      if (accounts.length === 0) {
        console.log("No accounts yet.");
        return;
      }
      const rows = accounts.map((a) => ({
        name: a.name,
        code: formatCode(generateTOTP(a)),
        code2: formatCode(
          generateTOTP(a, Date.now() + 1000 * (a.period || 30)),
        ),
        left: secondsRemaining(a.period || 30),
      }));
      const nameWidth = Math.max(
        10,
        Math.max(...rows.map((r) => r.name.length)),
      );
      const codeWidth = Math.max(
        8,
        Math.max(...rows.map((r) => r.code.length)),
      );
      console.log(
        `\t${"Account:".padEnd(nameWidth)}   ${"Code:".padEnd(codeWidth)}  ${"Next: ".padEnd(codeWidth)}   Time remaining:\n`,
      );
      for (const r of rows) {
        console.log(
          `\t${r.name.padEnd(nameWidth)}   ${r.code.padEnd(codeWidth)}  ${r.code2.padEnd(codeWidth)}   ${r.left}s`,
        );
      }
    };
    render();
    let lastMin = 100;
    setInterval(() => {
      const accounts = loadAccounts();
      // let min = 99;
      // if (accounts.length !== 0) {
      //   const rows = accounts.map((a) => ({
      //     left: secondsRemaining(a.period || 30),
      //   }));
      //   for (const r of rows) {
      //     min = Math.min(min, r.left);
      //   }
      // }
      // const anyPeriodOver = lastMin < min;
      // lastMin = min;
      // if (anyPeriodOver) {
      render(accounts);
      // }
    }, 900);
  }

  async function changePassword() {
    const accounts = loadAccounts();
    PASSWORD = await askNewPassword();
    PLAINTEXT = false;
    saveAccounts(accounts);
    console.log("Password updated.");
  }
  async function disableEncryption() {
    let answer = await ask(
      "This will store your secrets in a format anyone/any app will be able to read. Type 'yes' to continue: ",
    );
    if (answer !== "yes") {
      if (answer.toLowerCase() !== "yes") {
        console.log("Cancelled.");
        return;
      } else {
        answer = await ask("Type 'yes' (all lower case) to continue: ");
        if (answer !== "yes") {
          console.log("Cancelled.");
          return;
        }
      }
    }
    answer = await ask("Type 'yes'/'y' (case insensitive) to cancel: ");
    if (answer.toLowerCase() === "yes" || answer.toLowerCase() === "y") {
      console.log("Cancelled.");
      return;
    }

    const accounts = loadAccounts();
    PLAINTEXT = true;
    saveAccounts(accounts);
    console.log(
      "Your secrets are now stored in a format anyone/any app will be able to read.",
    );
  }

  function help(args) {
    switch (args.length) {
      case 0:
        console.log(`Usage:
  node ${selfFileName} add                    Add an account (from secret key)
  node ${selfFileName} list                   Print all current codes once
  node ${selfFileName} run                    Continuously print codes
  node ${selfFileName} verify <secret> <code> Checks if a code is valid
  node ${selfFileName} import <file>          Adds codes from file specified (Format: Proton-v1)
  node ${selfFileName} remove <name>          Remove an account
  node ${selfFileName} passwd                 Change/adds a master password
  node ${selfFileName} decrypt                Disable encryption
  node ${selfFileName} info                   Display info about current configuration
  node ${selfFileName} help [command]         shows this menu, or a help menu about <command>`);
        break;
      case 1:
        switch (args[0]) {
          case "add":
            console.log(
              `node ${selfFileName} add
  asks for an account name, the secret, the period, and the code length, then adds to the file the new account`,
            );

            break;
          case "list":
            console.log(
              `node ${selfFileName} list
  prints all of the account names, current codes, and next codes. Also the time remaining until any of the codes expire`,
            );

            break;
          case "run":
            console.log(
              `node ${selfFileName} run
  prints all of the account names, current codes, next codes, and times remaining on the current codes, then when the period is over, prints all of the new codes, continuously`,
            );

            break;
          case "verify":
            console.log(
              `node ${selfFileName} verify <secret> <code>
  checks and outputs if the <code> matches the <secret> (currently)`,
            );

            break;
          case "import":
            console.log(
              `node ${selfFileName} import <file>
  imports accounts/secrets from the <file>, using Proton's v1 format
  format example:
{
  "version": 1,
  "entries": [
    {
      "id": "[a uuid]",
      "content": {
        "uri": "otpauth://totp/[account]?secret=[secret]&issuer=[issuer]&algorithm=[algorithm]&digits=[number of digits]&period=[length of period (s)]",
        "entry_type": "Totp",
        "name": "[Account Name]"
      },
      "note": [Any note, if present (else null)]
    },
    {
      "id": "[a different uuid]",
      "content": {
        "uri": "otpauth://totp/[account]?secret=[secret]&issuer=[issuer]&algorithm=[algorithm]&digits=[number of digits]&period=[length of period (s)]",
        "entry_type": "Totp",
        "name": "[Different Acc Name]"
      },
      "note": [Any note, if present (else null)]
    }
  ]
}`,
            );

            break;
          case "remove":
            console.log(
              `node ${selfFileName} remove <name>
  removes the account matching <name>, if such an account exists.`,
            );

            break;
          case "passwd":
            console.log(
              `node ${selfFileName} passwd
  if a password is set (file is encrypted) it changes the current password to a new password
  if a the file is unencrypted, it encrypts it using a new password`,
            );

            break;
          case "decrypt":
            console.log(
              `node ${selfFileName} decrypt
  disables encryption, and writes out the secret-codes file as json`,
            );

            break;
          case "info":
            console.log(
              `node ${selfFileName} info
  displays information read from the config file`,
            );

            break;
          case "help":
            console.log(`node ${selfFileName} help [command]
  displays a general help menu when no <command> is passed,
  displays more detailed information about <command> if passed`);

            break;

          default:
            break;
        }
        break;
      default:
        console.log("Error: too many arguments passed.");
        help([args[0]]);
        break;
    }
  }

  const [, , command, ...args] = process.argv;
  const NEEDS_STORE = [
    "add",
    "remove",
    "list",
    "run",
    "import",
    "passwd",
    "decrypt",
  ];
  (async () => {
    if (NEEDS_STORE.includes(command)) await unlock();

    switch (command) {
      case "add":
        return addAccount();
      case "remove":
        return removeAccount(args.join(" "));
      case "list":
        return showOnce();
      case "run":
        return runLive();
      case "import":
        return importFile(args.join(" "));
      case "verify":
        return verifyTOTPPair(args[1], args[0]);
      case "passwd":
        return changePassword();
      case "decrypt":
        return disableEncryption();
      case "info":
        return displayConfig();
      case "help":
      default:
        help(args);
    }
  })();

  // Extras:
  async function bonusFeature(
    task,
    userCodeUri,
    siteSecret,
    algorithm = "SHA1",
    digits = DIGITS,
    period = PERIOD,
  ) {
    const QRCode = require("qrcode");
    let uri;
    function _random(length, chars) {
      var result = "";
      if (chars == undefined)
        chars =
          "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
      if (length == undefined) length = 10;
      for (var i = length; i > 0; --i)
        result += chars[crypto.randomInt(chars.length)];
      return result;
    }
    function createTOTPPair(
      user = "userID",
      site = "siteID",
      algorithm = "SHA1",
      digits = "6",
      period = "30",
      format = "uri",
      inSecret = null,
    ) {
      const secret =
        inSecret !== null ? inSecret : _random(32, BASE32_ALPHABET);
      const uri =
        "otpauth://totp/" +
        encodeURI(user) +
        "?secret=" +
        secret +
        "&algorithm=" +
        algorithm +
        "&digits=" +
        digits +
        "&period=" +
        period +
        "&issuer=" +
        encodeURI(site);

      return format == "uri"
        ? uri
        : {
            secret,
            account: encodeURI(user),
            issuer: encodeURI(site),
            algorithm,
            digits,
            period,
          };
    }

    function verifyTOTPPair(
      code,
      secret,
      algorithm = "SHA1",
      digits = 6,
      period = 30,
    ) {
      const counter = Math.floor(Date.now() / 1000 / period);
      const counterBuf = Buffer.alloc(8);
      counterBuf.writeBigUInt64BE(BigInt(counter));

      const hmac = crypto
        .createHmac(
          algorithm.toLowerCase().replace("-", ""),
          base32Decode(secret),
        )
        .update(counterBuf)
        .digest();

      const offset = hmac[hmac.length - 1] & 0x0f;
      const binary =
        ((hmac[offset] & 0x7f) << 24) |
        (hmac[offset + 1] << 16) |
        (hmac[offset + 2] << 8) |
        hmac[offset + 3];

      const generated = String(binary % 10 ** digits).padStart(digits, "0");

      const verified = generated === code;

      console.log("Verified: " + verified);

      return verified;
    }
    function modQRStringToTerminalQRText(str) {
      const doubleSized = false;
      const qr = str;
      const doubleRows = qr.split("n");
      let rows = [""];
      const zeroChar = "  ";
      const oneChar = "█";
      for (let i = 0; i < doubleRows.length; i++) {
        const doubleRow = doubleRows[i];
        let rowA = "";
        let rowB = "";
        String(doubleRow)
          .split("")
          .forEach((char) => {
            switch (char) {
              case "A":
                rowA += zeroChar;
                rowB += zeroChar;
                if (doubleSized) rowA += zeroChar;
                if (doubleSized) rowB += zeroChar;
                break;
              case "B":
                rowA += oneChar;
                rowB += oneChar;
                if (doubleSized) rowA += oneChar;
                if (doubleSized) rowB += oneChar;
                break;
              case "C":
                rowA += oneChar;
                rowB += zeroChar;
                if (doubleSized) rowA += oneChar;
                if (doubleSized) rowB += zeroChar;
                break;
              case "D":
                rowA += zeroChar;
                rowB += oneChar;
                if (doubleSized) rowA += zeroChar;
                if (doubleSized) rowB += oneChar;
                break;
              default:
                console.log("Error", " ", i, " ", doubleRow, " ", char);

                break;
            }
          });
        if (!(rowA.replace(/█/g, "") == rowA)) {
          rows.push(rowA);
          if (doubleSized) rows.push(rowA);
        }
        if (!(rowB.replace(/█/g, "") == rowB)) {
          rows.push(rowB);
          if (doubleSized) rows.push(rowB);
        }
      }
      rows.push("");
      console.log(rows.join("\n  "));
    }
    async function printQR() {
      const text = await QRCode.toString(
        uri,
        { type: "utf8", margin: 0 },
        { errorCorrectionLevel: "H" },
      );
      // console.log(uri);
      console.log(
        modQRStringToTerminalQRText(
          text
            .replace(/ /g, "A")
            .replace(/█/g, "B")
            .replace(/▀/g, "C")
            .replace(/▄/g, "D")
            .replace(/\n/g, "n")
            .replace(/(?![ABCDn])./g, "E"),
        ),
      );
      // console.log(text.replace(/ /g, "  "));
    }

    async function saveQR() {
      let filePathA =
        "/tmp/selfAuthV0.1-" +
        randRunningID +
        "/QRcodes/" +
        Date.now() +
        "small.png";
      let filePathB =
        "/tmp/selfAuthV0.1-" +
        randRunningID +
        "/QRcodes/" +
        Date.now() +
        "big.png";
      if (!fs.existsSync("/tmp/selfAuthV0.1-" + randRunningID + "/QRcodes/")) {
        fs.mkdirSync("/tmp/selfAuthV0.1-" + randRunningID + "/QRcodes/", {
          recursive: true,
        });
      }
      await QRCode.toFile(
        filePathA,
        uri,
        { type: "utf8", margin: 0 },
        { errorCorrectionLevel: "L" },
      );
      await QRCode.toFile(
        filePathB,
        uri,
        { type: "utf8", margin: 0 },
        { errorCorrectionLevel: "H" },
      );
      console.log("Saved " + filePathA + "  /  " + filePathB);
      const { exec } = require("child_process");
      exec(`xdg-open ${filePathA}`);
      exec(`xdg-open ${filePathB}`);
    }

    async function getDataURL() {
      return QRCode.toDataURL(uri);
    }

    switch (task) {
      case "create":
        uri = createTOTPPair(userCodeUri, siteSecret);
        console.log(uri);
        printQR();
        saveQR();
        break;
      case "verify":
        verifyTOTPPair(userCodeUri, siteSecret, algorithm, digits, period);
      case "new":
        const TOTPKeyObj = createTOTPPair(
          userCodeUri,
          siteSecret,
          algorithm,
          digits,
          period,
          "obj",
        );
        uri =
          "otpauth://totp/" +
          TOTPKeyObj.account +
          "?secret=" +
          TOTPKeyObj.secret +
          "&algorithm=" +
          TOTPKeyObj.algorithm +
          "&digits=" +
          TOTPKeyObj.digits +
          "&period=" +
          TOTPKeyObj.period +
          "&issuer=" +
          TOTPKeyObj.issuer;

        console.log(uri);
        printQR();
        saveQR();

        await unlock();
        addAccount(
          `${TOTPKeyObj.issuer}: ${TOTPKeyObj.account}`,
          TOTPKeyObj.secret,
          TOTPKeyObj.digits,
          TOTPKeyObj.period,
          TOTPKeyObj.algorithm,
        );
      case "qr":
        uri = userCodeUri;
        console.log(uri);
        printQR();
        saveQR();
      default:
        break;
    }
  }
  // bonusFeature("create", "jane.doe@email.com", "example.com");
  // bonusFeature("verify", "ABBIEBYE6CH304R", "809266", "SHA256");
  // bonusFeature("add", "jane.doe@email.com", "example.com", "SHA1", "8", "30");
  // bonusFeature("qr", "otpauth://totp/jane.doe%40email.com?secret=ABC234&algorithm=SHA1&digits=6&period=30&issuer=example.com");
}

selfAuthTOTPv0dot1();
