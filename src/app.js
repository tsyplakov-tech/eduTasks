import express from "express";
import { fileURLToPath } from "node:url";
import multer from "multer";
import { constants, privateDecrypt } from "node:crypto";
import { promisify } from "node:util";
import { gzip } from "node:zlib";

const app = express();
const PORT = 3000;

// const AUTHOR = "7c540331-e84d-451a-bd11-4b1c367bb66d";
const AUTHOR = "mrrufrus"

const fetchPath = fileURLToPath(
  new URL("../public/fetch.html", import.meta.url),
);

// Глобальные HTTP-заголовки
app.use((req, res, next) => {
  res.setHeader("X-Author", AUTHOR);
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "x-test,ngrok-skip-browser-warning,Content-Type,Accept,Access-Control-Allow-Headers",
  );
  next();
});

// GET /
app.get("/", (req, res) => {
  const { user } = req.query;
  if (typeof user === "string" && user.length > 0) {
    const name = user.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
    return res.type("html").send(`<h1>Привет, ${name}!</h1>`);
  }

  res.type("text/plain");
  res.status(200).send(AUTHOR);
});

// GET /login/
app.get("/login/", (req, res) => {
  res.type("text/plain");
  res.status(200).send(AUTHOR);
});

app.get("/id/:N", async (req, res) => {
  try {
      const response = await fetch(`https://nd.kodaktor.ru/users/${encodeURIComponent(req.params.N)}`);

      if (!response.ok) {
        return res.sendStatus(response.status);
      }

      const data = await response.json();

      res.type("text/plain").send(data.login);
  } catch {
    res.sendStatus(502);
  }
})

app.get("/hour/", (req, res) => {
  const date = new Date();

  res.type("text/plain");
  res.status(200).send(
    new Intl.DateTimeFormat("en-GB", {
      timeStyle: "short",
      timeZone: "Europe/Moscow",
    })
      .format(date)
      .slice(0, 2),
  );
});

const parseDecypherForm = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 64 * 1024, fieldSize: 64 * 1024, files: 2, fields: 2 },
}).fields([
  { name: "key", maxCount: 1 },
  { name: "secret", maxCount: 1 },
]);
const keysFormPath = fileURLToPath(
  new URL("../public/keys_form.html", import.meta.url),
);

app.get("/keys_form", (req, res) => {
  res.sendFile(keysFormPath);
});

app.post("/decypher/", parseDecypherForm, (req, res) => {
  const { key, secret } = req.body ?? {};
  const privateKey = req.files?.key?.[0]?.buffer ?? key;
  const ciphertext = req.files?.secret?.[0]?.buffer ?? (
    typeof secret === "string" ? Buffer.from(secret, "base64") : undefined
  );

  if (
    !(typeof privateKey === "string" || Buffer.isBuffer(privateKey)) ||
    privateKey.length === 0 || !ciphertext?.length
  ) {
    return res.sendStatus(400);
  }

  try {
    const decrypted = privateDecrypt(
      { key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" },
      ciphertext,
    );

    return res.type("text/plain").send(decrypted.toString("utf8"));
  } catch {
    return res.sendStatus(400);
  }
});

const gzipFile = promisify(gzip);

function parseSingleUpload(fieldName, fileSize) {
  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize, files: 1, fields: 0 },
  }).single(fieldName);

  return (req, res, next) => {
    upload(req, res, (error) => {
      if (error) {
        return res.sendStatus(error.code === "LIMIT_FILE_SIZE" ? 413 : 400);
      }

      return next();
    });
  };
}

app.post("/zipper", parseSingleUpload("file", 1024 * 1024), async (req, res) => {
  if (!req.file) {
    return res.sendStatus(400);
  }

  const compressed = await gzipFile(req.file.buffer);
  return res.attachment("result.gz").type("application/gzip").send(compressed);
});

const pngSignature = Buffer.from("89504e470d0a1a0a", "hex");

app.post("/size2json/", parseSingleUpload("image", 10 * 1024 * 1024), (req, res) => {
  const image = req.file?.buffer;
  // The signature and complete IHDR chunk occupy the first 33 bytes.
  if (
    !image || image.length < 33 ||
    !image.subarray(0, 8).equals(pngSignature) ||
    image.readUInt32BE(8) !== 13 ||
    image.toString("ascii", 12, 16) !== "IHDR"
  ) {
    return res.sendStatus(400);
  }

  const width = image.readUInt32BE(16);
  const height = image.readUInt32BE(20);
  if (width === 0 || height === 0 || width > 0x7fffffff || height > 0x7fffffff) {
    return res.sendStatus(400);
  }

  return res.json({ width, height });
});

// GET /sample/
app.get("/sample/", (req, res) => {
  res.type("text/plain");
  res.status(200).send("function task(x) {return x ** x}");
});

// GET /promise/
app.get("/promise/", (req, res) => {
  res.type("text/plain");
  res.setHeader("Content-Disposition", "inline");
  res
    .status(200)
    .send(
      "function task(x) {\n" +
        '\treturn new Promise((res, rej) => (x < 18 ? res("yes") : rej("no")));\n' +
        "}",
    );
});

// GET /fetch/
app.get("/fetch/", (req, res) => {
  res.status(200).sendFile(fetchPath);
});

// Все методы /result4/: тело сохраняется как текст независимо от Content-Type.
app.all("/result4/", express.text({ type: () => true }), (req, res) => {
  const response = {
    message: AUTHOR,
    "x-result": req.get("x-test") ?? "",
    "x-body": req.body ?? "",
  };
  res.status(200).json(response);
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
