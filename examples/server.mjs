// Minimal example service for trying the library against a real wallet.
// Run with: npm run example   (builds first, then starts this server)
//
//   PORT              default 3000
//   PUBLIC_ORIGIN     the origin the browser uses to open the page, default http://localhost:PORT
//                     (must match exactly: scheme, host and port, no trailing slash)
//   TRUST_ANCHOR_DIR  folder of trusted issuer (IACA) certificates in PEM, *.pem.
//                     Default: examples/trust-anchors. Only credentials issued by these are accepted.
//   CAPTURE_DIR       optional. If set, each decrypted response is saved there, as
//                     <transactionId>.cbor (the DeviceResponse) and <transactionId>.transcript.cbor,
//                     to use as test fixtures. It contains personal data (even from a test
//                     credential), so keep it out of git and delete it when done.
//
// Routes:
//   GET  /                          the test page
//   POST /transactions              starts a transaction, returns { transactionId, deviceRequest, encryptionInfo }
//   POST /transactions/:id/response verifies the wallet's response and returns the result,
//                                   or says exactly which check failed

import { X509Certificate } from "node:crypto";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import {
  DeviceResponseVerificationError,
  InMemoryTransactionStore,
  ResponseDecryptionError,
  StaticTrustAnchorProvider,
  TransactionExpiredError,
  TransactionNotFoundError,
  Verifier,
} from "../dist/index.js";

const port = Number(process.env.PORT ?? 3000);
const origin = process.env.PUBLIC_ORIGIN ?? `http://localhost:${port}`;
const captureDir = process.env.CAPTURE_DIR;

// ---- trusted issuers ----
const trustDir = process.env.TRUST_ANCHOR_DIR ?? fileURLToPath(new URL("./trust-anchors", import.meta.url));
const pemFiles = (await readdir(trustDir)).filter((name) => name.endsWith(".pem")).sort();
if (pemFiles.length === 0) {
  console.error(`No *.pem trust anchors in ${trustDir}. Nothing could be verified, so not starting.`);
  process.exit(1);
}
const pems = await Promise.all(pemFiles.map((name) => readFile(`${trustDir}/${name}`, "utf8")));
console.log(`Trusting ${pems.length} issuer certificate(s) from ${trustDir}:`);
pems.forEach((pem, i) => {
  const certificate = new X509Certificate(pem);
  console.log(`  ${pemFiles[i]}: ${certificate.subject.replace(/\n/g, ", ")}  sha256 ${certificate.fingerprint256}`);
});

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const verifier = new Verifier({
  store: new InMemoryTransactionStore(),
  origin,
  trustAnchors: new StaticTrustAnchorProvider(pems),
  // Diagnostics only: called with the decrypted response before it is verified.
  onDecrypted: captureDir
    ? async ({ transactionId, deviceResponse, sessionTranscript }) => {
        if (!UUID.test(transactionId)) return; // ids are issued by the library, so this is only a guard
        await mkdir(captureDir, { recursive: true });
        await writeFile(`${captureDir}/${transactionId}.cbor`, deviceResponse, { mode: 0o600 });
        await writeFile(`${captureDir}/${transactionId}.transcript.cbor`, sessionTranscript, { mode: 0o600 });
        console.log(`saved the decrypted response and transcript to ${captureDir}/${transactionId}.*`);
      }
    : undefined,
});

// What we ask the wallet for. Change freely.
const mdlRequest = {
  docRequests: [
    {
      docType: "org.iso.18013.5.1.mDL",
      nameSpaces: {
        "org.iso.18013.5.1": { family_name: false, given_name: false, birth_date: false },
      },
    },
  ],
};

function jsonReplacer(_key, value) {
  if (value instanceof Uint8Array) return `<${value.length} bytes>`;
  if (value instanceof Map) return Object.fromEntries(value);
  return value;
}

function sendJson(res, status, body) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body, jsonReplacer));
}

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

// Turns a failure into a status and a body. The `code` says which check failed.
function describeFailure(error) {
  if (error instanceof DeviceResponseVerificationError) {
    return { status: 422, body: { verified: false, code: error.code, message: error.message } };
  }
  if (error instanceof ResponseDecryptionError) {
    // Usually the wallet saw a different origin than PUBLIC_ORIGIN, or this is not our transaction.
    return { status: 422, body: { verified: false, code: "decryption_failed", message: error.message } };
  }
  if (error instanceof TransactionNotFoundError) {
    return { status: 404, body: { verified: false, code: "unknown_transaction", message: error.message } };
  }
  if (error instanceof TransactionExpiredError) {
    return { status: 410, body: { verified: false, code: "expired_transaction", message: error.message } };
  }
  return null;
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? "/", origin);

    if (req.method === "GET" && url.pathname === "/") {
      const html = await readFile(new URL("./index.html", import.meta.url));
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(html);
      return;
    }

    if (req.method === "POST" && url.pathname === "/transactions") {
      const created = await verifier.createTransaction(mdlRequest);
      console.log("transaction created", created.transactionId);
      sendJson(res, 201, created);
      return;
    }

    const responseRoute = url.pathname.match(/^\/transactions\/([^/]+)\/response$/);
    if (req.method === "POST" && responseRoute) {
      let response;
      try {
        response = JSON.parse(await readBody(req))?.response;
      } catch {
        // handled below
      }
      if (typeof response !== "string") {
        sendJson(res, 400, { error: "expected a JSON body with a string `response` member" });
        return;
      }

      const id = responseRoute[1];
      try {
        const result = await verifier.completeTransaction(id, response);

        console.log(`VERIFIED response for ${id}`);
        for (const document of result.documents) {
          console.log(`  ${document.docType}, issued by ${document.issuer.documentSigner} under ${document.issuer.trustAnchor}`);
          for (const element of document.elements) {
            console.log(`    ${element.nameSpace} / ${element.identifier} = ${JSON.stringify(element.value, jsonReplacer)}`);
          }
        }
        for (const item of result.missing) console.log(`  not returned: ${JSON.stringify(item)}`);

        // A real service would return only what its page needs, not everything. This is a demo.
        sendJson(res, 200, { verified: true, ...result });
      } catch (error) {
        const failure = describeFailure(error);
        if (!failure) throw error;
        console.error(`REJECTED response for ${id}: ${failure.body.code}: ${failure.body.message}`);
        sendJson(res, failure.status, failure.body);
      }
      return;
    }

    sendJson(res, 404, { error: "not found" });
  } catch (error) {
    console.error(error);
    sendJson(res, 500, { error: "internal error" });
  }
});

server.listen(port, () => {
  console.log(`Listening on port ${port}`);
  console.log(`Open ${origin} in the browser (transactions are issued for this origin)`);
});
