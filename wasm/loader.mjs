// SPDX-License-Identifier: MIT OR Apache-2.0

const loaded = new Map();
const textEncoder = new TextEncoder();

function resolveVariant(variant) {
  const name = variant ?? "full";
  if (name !== "full" && name !== "compact") {
    throw new Error(`Unknown @sorane/pdf variant: ${name} (expected "full" or "compact")`);
  }
  return name;
}

function isNodeFileUrl(url) {
  return url.protocol === "file:" && typeof process !== "undefined" && Boolean(process.versions?.node);
}

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (typeof input === "string") return textEncoder.encode(input);
  throw new TypeError("input must be a Uint8Array, ArrayBuffer, ArrayBufferView, or string");
}

function toDerArray(items) {
  if (items === undefined || items === null) return [];
  if (!Array.isArray(items)) {
    throw new TypeError("expected an array of DER byte buffers");
  }
  return items.map((item) => toBytes(item));
}

function serializeOptionalJson(value) {
  if (value === undefined || value === null) return undefined;
  return typeof value === "string" ? value : JSON.stringify(value);
}

function requireFullExport(mod, exportName, apiName) {
  if (typeof mod[exportName] !== "function") {
    throw new Error(`${apiName} requires the @sorane/pdf "full" variant`);
  }
  return mod[exportName];
}

const SHA384_SRI_RE = /^sha384-[A-Za-z0-9+/]{64}$/;

function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  }
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

/**
 * Compute a CNSA 2.0 compliant SHA-384 SRI digest (`sha384-<base64>`) for raw bytes.
 */
export async function computeBytesSha384Sri(input) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("SubtleCrypto is required to verify WebAssembly integrity");
  }
  const bytes = toBytes(input);
  const digest = new Uint8Array(await subtle.digest("SHA-384", bytes));
  return `sha384-${bytesToBase64(digest)}`;
}

/**
 * Verify raw bytes against an expected SHA-384 SRI digest (`sha384-<64 base64 chars>`).
 * Fails closed on invalid digest format or mismatch.
 */
export async function verifyBytesSha384(input, expectedSri, label = "@sorane/pdf WebAssembly artifact") {
  if (typeof expectedSri !== "string" || !SHA384_SRI_RE.test(expectedSri)) {
    throw new Error(`Invalid SHA-384 SRI digest for ${label}: ${String(expectedSri)}`);
  }
  const actual = await computeBytesSha384Sri(input);
  if (actual !== expectedSri) {
    throw new Error(`SHA-384 integrity mismatch for ${label} (expected ${expectedSri}, got ${actual})`);
  }
  return actual;
}

const BUILTIN_WASM_INTEGRITY = /* @WASM_INTEGRITY_MAP@ */ null;
const manifestCache = new Map();

async function readManifestIntegrity(manifestUrl, key) {
  const url = typeof manifestUrl === "string" ? new URL(manifestUrl, import.meta.url) : manifestUrl;
  let pending = manifestCache.get(url.href);
  if (!pending) {
    pending = (async () => {
      if (isNodeFileUrl(url)) {
        const { readFile } = await import("node:fs/promises");
        return JSON.parse(await readFile(url, "utf8"));
      }
      const res = await fetch(url, { credentials: "same-origin", redirect: "error" });
      if (!res.ok) {
        throw new Error(`Failed to fetch @sorane/pdf manifest (${res.status}): ${url.href}`);
      }
      return res.json();
    })();
    manifestCache.set(url.href, pending);
    pending.catch(() => {
      if (manifestCache.get(url.href) === pending) manifestCache.delete(url.href);
    });
  }
  const manifest = await pending;
  const entry = manifest?.files?.[key];
  const sri = typeof entry?.integrity === "string"
    ? entry.integrity
    : typeof entry?.sha384 === "string"
      ? entry.sha384
      : null;
  if (!sri || !SHA384_SRI_RE.test(sri)) {
    throw new Error(`Missing or invalid SHA-384 integrity entry for "${key}" in ${url.href}`);
  }
  return sri;
}

async function resolveExpectedIntegrity(options, variant) {
  if (options.wasmIntegrity !== undefined && options.wasmIntegrity !== null) {
    if (typeof options.wasmIntegrity !== "string" || !SHA384_SRI_RE.test(options.wasmIntegrity)) {
      throw new Error(`Invalid SHA-384 SRI digest for @sorane/pdf: ${String(options.wasmIntegrity)}`);
    }
    return options.wasmIntegrity;
  }
  if (options.allowUnverified === true) {
    return null;
  }
  if (options.wasmBytes !== undefined || options.wasmUrl !== undefined) {
    throw new Error(
      "Missing required SHA-384 wasmIntegrity for custom @sorane/pdf Wasm input; pass options.wasmIntegrity or explicitly set allowUnverified: true",
    );
  }
  const key = `${variant}/sorane_pdf_bg.wasm`;
  const builtin = BUILTIN_WASM_INTEGRITY && typeof BUILTIN_WASM_INTEGRITY === "object"
    ? BUILTIN_WASM_INTEGRITY[key]
    : undefined;
  if (typeof builtin === "string" && SHA384_SRI_RE.test(builtin)) {
    return builtin;
  }
  const manifestTarget = options.manifestUrl ?? new URL("./manifest.json", import.meta.url);
  return readManifestIntegrity(manifestTarget, key);
}

async function initFromBytes(mod, bytes, expectedSri, label) {
  if (expectedSri) {
    await verifyBytesSha384(bytes, expectedSri, label);
    const compiled = await WebAssembly.compile(bytes);
    await mod.default({ module_or_path: compiled });
  } else {
    await mod.default({ module_or_path: bytes });
  }
}

/**
 * Initialize and cache the `@sorane/pdf` WebAssembly module.
 * Works in both browsers (`fetch`) and Node.js (`file://`).
 * Fails closed without a verified SHA-384 SRI digest unless `wasmModule` or `allowUnverified: true` is passed.
 */
export async function initPdf(options = {}) {
  const variant = resolveVariant(options.variant);
  const hasEphemeralInput = Boolean(options.wasmBytes || options.wasmModule);
  const customKey =
    options.moduleUrl || options.wasmUrl || options.wasmIntegrity || options.manifestUrl || options.allowUnverified || hasEphemeralInput
      ? `${variant}:${String(options.moduleUrl ?? "")}:${String(options.wasmUrl ?? "")}:${String(options.wasmIntegrity ?? "")}:${String(options.manifestUrl ?? "")}:${Boolean(options.allowUnverified)}:${hasEphemeralInput ? "direct" : ""}`
      : variant;

  const existing = loaded.get(customKey);
  if (existing && !hasEphemeralInput) return existing;

  const ready = (async () => {
    const moduleTarget = options.moduleUrl ?? new URL(`./${variant}/sorane_pdf.js`, import.meta.url);
    const mod = await import(typeof moduleTarget === "string" ? moduleTarget : moduleTarget.href);

    if (options.wasmModule) {
      await mod.default({ module_or_path: options.wasmModule });
    } else if (options.wasmBytes) {
      const expectedSri = await resolveExpectedIntegrity(options, variant);
      await initFromBytes(mod, toBytes(options.wasmBytes), expectedSri, "@sorane/pdf Wasm bytes");
    } else {
      const expectedSri = await resolveExpectedIntegrity(options, variant);
      const wasmTarget = options.wasmUrl ?? new URL(`./${variant}/sorane_pdf_bg.wasm`, import.meta.url);
      const url = typeof wasmTarget === "string" ? new URL(wasmTarget, import.meta.url) : wasmTarget;
      if (isNodeFileUrl(url)) {
        const { readFile } = await import("node:fs/promises");
        await initFromBytes(mod, await readFile(url), expectedSri, url.href);
      } else if (expectedSri) {
        const res = await fetch(url, {
          integrity: expectedSri,
          credentials: "same-origin",
          redirect: "error",
        });
        if (!res.ok) {
          throw new Error(`Failed to fetch @sorane/pdf Wasm (${res.status}): ${url.href}`);
        }
        await initFromBytes(mod, new Uint8Array(await res.arrayBuffer()), expectedSri, url.href);
      } else {
        await mod.default({ module_or_path: url });
      }
    }
    return mod;
  })();

  if (!hasEphemeralInput) {
    loaded.set(customKey, ready);
    ready.catch(() => {
      if (loaded.get(customKey) === ready) loaded.delete(customKey);
    });
  }
  return ready;
}

/**
 * Inspect raw PDF bytes and return a JSON string describing metadata, XMP, Tagged PDF structure,
 * page labels, text, and embedded files. Pass `options.password` to unlock password-protected PDFs.
 */
export async function inspectPdfJson(input, options = {}) {
  const mod = await initPdf(options);
  if (options.password !== undefined) {
    return mod.inspect_pdf_with_password_json(toBytes(input), options.password);
  }
  return mod.inspect_pdf_json(toBytes(input));
}

/**
 * Inspect raw PDF bytes and return the parsed inspection object.
 */
export async function inspectPdf(input, options = {}) {
  return JSON.parse(await inspectPdfJson(input, options));
}

/**
 * Render a single 1-indexed PDF page into a Strict-CSP-safe standalone SVG document.
 * Pass `options.password` to unlock password-protected PDFs.
 */
export async function renderPdfPageSvg(input, pageNumber, options = {}) {
  const mod = await initPdf(options);
  if (options.password !== undefined) {
    return mod.render_pdf_page_svg_with_password(toBytes(input), pageNumber, options.password);
  }
  return mod.render_pdf_page_svg(toBytes(input), pageNumber);
}

/**
 * Render up to `options.maxPages` (default 16) PDF pages into Strict-CSP-safe SVG records as JSON.
 * Pass `options.password` to unlock password-protected PDFs.
 */
export async function renderPdfPagesSvgJson(input, options = {}) {
  const mod = await initPdf(options);
  if (options.password !== undefined) {
    return mod.render_pdf_pages_svg_with_password_json(
      toBytes(input),
      options.maxPages,
      options.password,
    );
  }
  return mod.render_pdf_pages_svg_json(toBytes(input), options.maxPages);
}

/**
 * Render up to `options.maxPages` (default 16) PDF pages into Strict-CSP-safe SVG page objects.
 */
export async function renderPdfPagesSvg(input, options = {}) {
  return JSON.parse(await renderPdfPagesSvgJson(input, options));
}

/**
 * Render up to `options.maxPages` (default 16) PDF pages into a Strict-CSP-safe HTML fragment.
 * Pass `options.password` to unlock password-protected PDFs.
 */
export async function renderPdfPagesHtml(input, options = {}) {
  const mod = await initPdf(options);
  if (options.password !== undefined) {
    return mod.render_pdf_pages_html_with_password(
      toBytes(input),
      options.maxPages,
      options.password,
    );
  }
  return mod.render_pdf_pages_html(toBytes(input), options.maxPages);
}

/**
 * Statically audit raw PDF bytes for active content, XFA, URIs, embedded files, and Shadow Attacks.
 */
export async function auditPdfSecurityJson(input, options = {}) {
  const mod = await initPdf(options);
  return mod.audit_pdf_security_json(toBytes(input), serializeOptionalJson(options.audit));
}

/**
 * Statically audit raw PDF bytes and return the parsed audit report object.
 */
export async function auditPdfSecurity(input, options = {}) {
  return JSON.parse(await auditPdfSecurityJson(input, options));
}

/**
 * Disarm active PDF content (CDR) and return JSON `{ report, disarmed_pdf_base64 }`.
 */
export async function disarmPdfJson(input, options = {}) {
  const mod = await initPdf(options);
  return mod.disarm_pdf_json(toBytes(input), serializeOptionalJson(options.disarm));
}

/**
 * Disarm active PDF content (CDR) and return the parsed `{ report, disarmed_pdf_base64 }` object.
 */
export async function disarmPdf(input, options = {}) {
  return JSON.parse(await disarmPdfJson(input, options));
}

/**
 * Disarm active PDF content (CDR) and return reconstructed PDF bytes (`Uint8Array`).
 */
export async function disarmPdfBytes(input, options = {}) {
  const mod = await initPdf(options);
  return mod.disarm_pdf_bytes(toBytes(input), serializeOptionalJson(options.disarm));
}

/**
 * Embed one PDF/A-3 Associated File attachment via an incremental update.
 */
export async function embedPdfAttachment(pdfBytes, payload, attachmentOptions, options = {}) {
  const mod = await initPdf(options);
  return mod.embed_pdf_attachment(
    toBytes(pdfBytes),
    toBytes(payload),
    serializeOptionalJson(attachmentOptions) ?? "{}",
  );
}

/**
 * Embed uncompressed XMP metadata XML into Catalog `/Metadata` via an incremental update.
 */
export async function embedPdfXmp(pdfBytes, xmpBytes, options = {}) {
  const mod = await initPdf(options);
  return mod.embed_pdf_xmp(toBytes(pdfBytes), toBytes(xmpBytes));
}

/**
 * Embed one PDF/A-3 Associated File and optional XMP metadata in a single incremental update.
 */
export async function embedPdfA3Hybrid(pdfBytes, payload, attachmentOptions, options = {}) {
  const mod = await initPdf(options);
  const xmp = options.xmp !== undefined && options.xmp !== null ? toBytes(options.xmp) : undefined;
  return mod.embed_pdf_a3_hybrid(
    toBytes(pdfBytes),
    toBytes(payload),
    xmp,
    serializeOptionalJson(attachmentOptions) ?? "{}",
  );
}

/**
 * Return bundled Japanese public-document CA trust presets (empty in `compact` variant).
 */
export async function trustPresets(options = {}) {
  const mod = await initPdf(options);
  return JSON.parse(mod.trust_presets_json());
}

/**
 * Convert an IEEE P1363 raw ECDSA signature (`r || s`, e.g. from `crypto.subtle.sign`) to ASN.1 DER.
 */
export async function ecdsaP1363ToDer(rawSignature, options = {}) {
  const mod = await initPdf(options);
  return mod.ecdsa_p1363_to_der(toBytes(rawSignature));
}

/**
 * Verify PDF / PAdES signatures and optional offline certificate paths. Requires the `full` variant.
 */
export async function verifyPdfSignaturesJson(input, options = {}) {
  if (typeof input === "string") {
    throw new TypeError("PAdES verification requires original PDF bytes");
  }
  const mod = await initPdf(options);
  const verifyFn = requireFullExport(mod, "verify_pdf_signatures_json", "verifyPdfSignaturesJson");
  const bytes = toBytes(input);
  if (options.trust === undefined) {
    return verifyFn(bytes);
  }
  const {
    trustAnchors,
    intermediates = [],
    crls = [],
    ocspResponses = [],
    verificationTimeUnixSeconds = Math.floor(Date.now() / 1000),
    requireRevocation = false,
  } = options.trust;
  if (!Number.isSafeInteger(verificationTimeUnixSeconds) || verificationTimeUnixSeconds <= 0) {
    throw new TypeError("verificationTimeUnixSeconds must be a positive safe integer");
  }
  return mod.verify_pdf_signatures_with_trust_json(
    bytes,
    toDerArray(trustAnchors),
    toDerArray(intermediates),
    toDerArray(crls),
    toDerArray(ocspResponses),
    BigInt(verificationTimeUnixSeconds),
    Boolean(requireRevocation),
  );
}

/**
 * Verify PDF / PAdES signatures and return parsed verification objects. Requires the `full` variant.
 */
export async function verifyPdfSignatures(input, options = {}) {
  return JSON.parse(await verifyPdfSignaturesJson(input, options));
}

function preparePadesSignatureWithMod(mod, pdfBytes, signerCertDer, signOptions = {}, options = {}) {
  const prepareFn = requireFullExport(mod, "prepare_pades_signature", "preparePadesSignature");
  const isObjectOpts = signOptions && typeof signOptions === "object";
  const chain = toDerArray(
    options.chainCertsDer ?? (isObjectOpts ? signOptions.chainCertsDer : undefined) ?? [],
  );
  let jsonOpts = signOptions;
  if (isObjectOpts && "chainCertsDer" in signOptions) {
    const { chainCertsDer: _ignored, ...rest } = signOptions;
    jsonOpts = rest;
  }
  const handle = prepareFn(
    toBytes(pdfBytes),
    toBytes(signerCertDer),
    chain,
    serializeOptionalJson(jsonOpts),
  );
  return {
    signedAttrsDer() {
      return handle.signed_attrs_der();
    },
    byteRange() {
      return Array.from(handle.byte_range());
    },
    finalize(signatureDer, signatureTimestampTokenDer) {
      try {
        return handle.finalize(
          toBytes(signatureDer),
          signatureTimestampTokenDer ? toBytes(signatureTimestampTokenDer) : undefined,
        );
      } finally {
        handle.free();
      }
    },
    free() {
      handle.free();
    },
  };
}

/**
 * Prepare a two-phase PAdES-B-B / PAdES-B-T signature handle for WebCrypto, HSM, or KMS signing.
 * Call `handle.finalize(signatureDer, tsaTokenDer?)` or `handle.free()` when finished.
 */
export async function preparePadesSignature(
  pdfBytes,
  signerCertDer,
  signOptions = {},
  options = {},
) {
  const mod = await initPdf(options);
  return preparePadesSignatureWithMod(mod, pdfBytes, signerCertDer, signOptions, options);
}

/**
 * Sign a PDF using browser/Node WebCrypto (`crypto.subtle.sign`), automatically converting
 * ECDSA IEEE P1363 `(r || s)` output to ASN.1 DER `ECDSA-Sig-Value`.
 */
export async function signPdfPadesWebCrypto(pdfBytes, params, options = {}) {
  const {
    privateKey,
    signerCertDer,
    chainCertsDer = [],
    signatureTimestampTokenDer,
    subtle = globalThis.crypto?.subtle,
    signOptions = {},
  } = params ?? {};
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto is not available in this environment");
  }
  if (!privateKey) {
    throw new TypeError("params.privateKey (CryptoKey) is required");
  }

  const keyAlg = privateKey.algorithm?.name;
  const namedCurve = privateKey.algorithm?.namedCurve;
  const hashName =
    params.hash ??
    privateKey.algorithm?.hash?.name ??
    (namedCurve === "P-384" ? "SHA-384" : namedCurve === "P-521" ? "SHA-512" : "SHA-256");

  const digestMap = {
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512",
  };
  const digestAlg = signOptions.digest_algorithm ?? digestMap[hashName];
  if (!digestAlg) {
    throw new Error(`Unsupported WebCrypto hash algorithm: ${String(hashName)}`);
  }

  let sigAlg = signOptions.signature_algorithm;
  let webCryptoAlg;
  let isEcdsa = false;
  if (keyAlg === "ECDSA") {
    isEcdsa = true;
    sigAlg ??= `ecdsa-${digestAlg}`;
    webCryptoAlg = { name: "ECDSA", hash: { name: hashName } };
  } else if (keyAlg === "RSASSA-PKCS1-v1_5") {
    sigAlg ??= `rsa-pkcs1v15-${digestAlg}`;
    webCryptoAlg = { name: "RSASSA-PKCS1-v1_5" };
  } else {
    throw new Error(`Unsupported WebCrypto key algorithm for PAdES: ${String(keyAlg)}`);
  }

  // Initialize once so passing ephemeral wasmBytes/wasmModule cannot re-init and invalidate
  // the live WasmPreparedPadesSignature handle before finalize().
  const mod = await initPdf(options);
  const prepared = preparePadesSignatureWithMod(
    mod,
    pdfBytes,
    signerCertDer,
    {
      ...signOptions,
      digest_algorithm: digestAlg,
      signature_algorithm: sigAlg,
    },
    { ...options, chainCertsDer },
  );

  let finalized = false;
  try {
    const attrs = prepared.signedAttrsDer();
    const rawSig = new Uint8Array(await subtle.sign(webCryptoAlg, privateKey, attrs));
    const cmsSig = isEcdsa ? mod.ecdsa_p1363_to_der(rawSig) : rawSig;
    finalized = true;
    return prepared.finalize(cmsSig, signatureTimestampTokenDer);
  } finally {
    if (!finalized) {
      prepared.free();
    }
  }
}

/**
 * Append a `/DSS` (Document Security Store) incremental update (PAdES-B-LT).
 */
export async function appendPdfDss(pdfBytes, dss, options = {}) {
  const mod = await initPdf(options);
  const appendFn = requireFullExport(mod, "append_pdf_dss", "appendPdfDss");
  return appendFn(
    toBytes(pdfBytes),
    toDerArray(dss?.certs),
    toDerArray(dss?.crls),
    toDerArray(dss?.ocsps),
    serializeOptionalJson(dss?.vri),
  );
}

/**
 * Prepare a two-phase `ETSI.RFC3161` Document TimeStamp (`PAdES-B-LTA`).
 */
export async function preparePdfDocTimestamp(pdfBytes, docTsOptions = {}, options = {}) {
  const mod = await initPdf(options);
  const prepareFn = requireFullExport(
    mod,
    "prepare_pdf_doc_timestamp",
    "preparePdfDocTimestamp",
  );
  const handle = prepareFn(
    toBytes(pdfBytes),
    serializeOptionalJson(docTsOptions),
  );
  return {
    byteRange() {
      return Array.from(handle.byte_range());
    },
    timestampReqDer(digestAlgorithm = "sha256") {
      return handle.timestamp_req_der(digestAlgorithm);
    },
    finalize(timestampTokenDer) {
      try {
        return handle.finalize(toBytes(timestampTokenDer));
      } finally {
        handle.free();
      }
    },
    free() {
      handle.free();
    },
  };
}
