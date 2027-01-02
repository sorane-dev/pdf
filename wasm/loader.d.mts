// SPDX-License-Identifier: MIT OR Apache-2.0

export type ByteInput = Uint8Array | ArrayBuffer | ArrayBufferView | string;
export type PdfVariant = "full" | "compact";

export interface InitPdfOptions {
  variant?: PdfVariant;
  moduleUrl?: string | URL;
  wasmUrl?: string | URL;
  wasmBytes?: BufferSource;
  wasmModule?: WebAssembly.Module;
  wasmIntegrity?: string;
  manifestUrl?: string | URL;
  allowUnverified?: boolean;
}

export function computeBytesSha384Sri(input: ByteInput): Promise<string>;
export function verifyBytesSha384(
  input: ByteInput,
  expectedSri: string,
  label?: string,
): Promise<string>;

export interface PdfInspectOptions extends InitPdfOptions {
  /** Optional user or owner password for encrypted PDFs. */
  password?: string;
}

export interface PdfRenderOptions extends PdfInspectOptions {
  maxPages?: number;
}

export interface PdfAConformance {
  part: number;
  conformance?: string;
  rev?: string;
  label: string;
}

export interface PdfOutlineItem {
  title: string;
  page_number?: number;
  children?: PdfOutlineItem[];
}

export interface PdfStructureNode {
  role: string;
  namespace?: string;
  lang?: string;
  alt?: string;
  actual_text?: string;
  page_number?: number;
  text?: string;
  children?: PdfStructureNode[];
}

export interface PdfEmbeddedFile {
  name: string;
  mime_type?: string;
  description?: string;
  af_relationship?: string;
  size_bytes: number;
  is_xml: boolean;
  sha256?: string;
  artifact_kind?: string;
}

export interface PdfInspection {
  version: string;
  page_count: number;
  encrypted: boolean;
  decrypted?: boolean;
  pdfa_conformance?: PdfAConformance;
  language?: string;
  title?: string;
  author?: string;
  subject?: string;
  creator?: string;
  producer?: string;
  creation_date?: string;
  mod_date?: string;
  xmp_metadata_xml?: string;
  output_intents?: string[];
  outlines?: PdfOutlineItem[];
  page_labels?: string[];
  is_tagged?: boolean;
  structure_tree?: PdfStructureNode[];
  page_sizes_mm?: [number, number][];
  page_texts?: string[];
  embedded_files?: PdfEmbeddedFile[];
  form_field_count: number;
  signature_field_count: number;
  has_dss: boolean;
  diagnostics?: string[];
}

export interface PdfRenderedPage {
  page_number: number;
  width_pt: number;
  height_pt: number;
  svg: string;
  diagnostics?: string[];
}

export interface PdfAuditOptions {
  max_bytes?: number;
}

export interface PdfDisarmOptions {
  strict?: boolean;
}

export interface PdfAttachmentOptions {
  filename: string;
  mime_type?: string;
  description?: string;
  relationship?: "alternative" | "data" | "source" | "supplement" | "unspecified";
  creation_date_unix?: number;
  mod_date_unix?: number;
}

export interface PdfTrustVerificationOptions {
  trustAnchors: ByteInput[];
  intermediates?: ByteInput[];
  crls?: ByteInput[];
  ocspResponses?: ByteInput[];
  verificationTimeUnixSeconds?: number;
  requireRevocation?: boolean;
}

export interface PdfVisibleSignatureOptions {
  page_number: number;
  rect: [number, number, number, number];
  title?: string;
  lines?: string[];
}

export interface PadesSignOptions {
  digest_algorithm?: "sha256" | "sha384" | "sha512" | "sha3-256" | "sha3-384" | "sha3-512";
  signature_algorithm?:
    | "ecdsa-sha256"
    | "ecdsa-sha384"
    | "ecdsa-sha512"
    | "rsa-pkcs1v15-sha256"
    | "rsa-pkcs1v15-sha384"
    | "rsa-pkcs1v15-sha512"
    | "ml-dsa-44"
    | "ml-dsa-65"
    | "ml-dsa-87";
  field_name?: string;
  signer_name?: string;
  reason?: string;
  location?: string;
  signing_time_unix_seconds?: number;
  doc_mdp_permission?: 1 | 2 | 3;
  reserved_contents_bytes?: number;
  include_algorithm_protection?: boolean;
  include_ess_issuer_serial?: boolean;
  visible_signature?: PdfVisibleSignatureOptions;
  chainCertsDer?: ByteInput[];
}

export interface PreparedPadesSignatureHandle {
  signedAttrsDer(): Uint8Array;
  byteRange(): number[];
  finalize(signatureDer: ByteInput, signatureTimestampTokenDer?: ByteInput): Uint8Array;
  free(): void;
}

export interface WebCryptoPadesSignParams {
  privateKey: CryptoKey;
  signerCertDer: ByteInput;
  chainCertsDer?: ByteInput[];
  hash?: "SHA-256" | "SHA-384" | "SHA-512";
  signatureTimestampTokenDer?: ByteInput;
  subtle?: SubtleCrypto;
  signOptions?: PadesSignOptions;
}

export interface PdfDssVriEntry {
  signature_sha1_hex: string;
  certs_base64?: string[];
  crls_base64?: string[];
  ocsps_base64?: string[];
}

export interface PdfDssInput {
  certs?: ByteInput[];
  crls?: ByteInput[];
  ocsps?: ByteInput[];
  vri?: PdfDssVriEntry[];
}

export interface PdfDocTimestampOptions {
  field_name?: string;
  reserved_contents_bytes?: number;
}

export interface PreparedDocTimestampHandle {
  byteRange(): number[];
  timestampReqDer(digestAlgorithm?: string): Uint8Array;
  finalize(timestampTokenDer: ByteInput): Uint8Array;
  free(): void;
}

export function initPdf(options?: InitPdfOptions): Promise<Record<string, unknown>>;

export function inspectPdfJson(input: ByteInput, options?: PdfInspectOptions): Promise<string>;
export function inspectPdf(input: ByteInput, options?: PdfInspectOptions): Promise<PdfInspection>;

export function renderPdfPageSvg(
  input: ByteInput,
  pageNumber: number,
  options?: PdfInspectOptions,
): Promise<string>;
export function renderPdfPagesSvgJson(
  input: ByteInput,
  options?: PdfRenderOptions,
): Promise<string>;
export function renderPdfPagesSvg(
  input: ByteInput,
  options?: PdfRenderOptions,
): Promise<PdfRenderedPage[]>;
export function renderPdfPagesHtml(
  input: ByteInput,
  options?: PdfRenderOptions,
): Promise<string>;

export type PdfAuditSeverity = "low" | "medium" | "high" | "critical";

export type PdfFindingCode =
  | "input_size_limit_exceeded"
  | "pdf_java_script"
  | "pdf_active_action"
  | "pdf_xfa_form"
  | "pdf_unsafe_xmp_metadata"
  | "pdf_external_stream"
  | "pdf_external_uri"
  | "pdf_embedded_file"
  | "pdf_encrypted"
  | "pdf_shadow_update_risk"
  | "malformed_pdf"
  | (string & {});

export interface PdfSecurityFinding {
  code: PdfFindingCode;
  severity: PdfAuditSeverity;
  message: string;
  location?: string;
  snippet?: string;
}

export interface PdfSecurityAuditReport {
  safe: boolean;
  blocked_by_strict_parser: boolean;
  input_bytes: number;
  findings: PdfSecurityFinding[];
}

export type PdfDisarmActionKind = "stripped" | "normalized" | (string & {});

export interface PdfDisarmAction {
  kind: PdfDisarmActionKind;
  rule_id: string;
  location?: string;
  detail: string;
}

export interface PdfDisarmReport {
  engine_version: string;
  input_bytes: number;
  output_bytes: number;
  input_sha256: string;
  output_sha256: string;
  input_audit: PdfSecurityAuditReport;
  output_audit: PdfSecurityAuditReport;
  output_safe: boolean;
  signature_present: boolean;
  signature_invalidated: boolean;
  actions: PdfDisarmAction[];
  stripped_count: number;
  rewritten_count: number;
}

export interface PdfDisarmResult {
  report: PdfDisarmReport;
  disarmed_pdf_base64: string;
}

export interface TrustAnchorInfo {
  id: string;
  label: string;
  source_url: string;
  fingerprint_source_url: string;
  sha256: string;
  der_base64: string;
}

export interface TrustPresetInfo {
  id: string;
  label: string;
  default_enabled: boolean;
  anchors: TrustAnchorInfo[];
  intermediates: TrustAnchorInfo[];
}

export type PdfCoverage = "unverified" | "earlier_revision" | "current_revision";

export type PdfRevisionPostUpdate =
  | "none"
  | "ltv_only"
  | "content_modified"
  | "unknown"
  | (string & {});

export type SignatureCheck =
  | { status: "match" }
  | { status: "mismatch" }
  | { status: "unsupported"; reason: string }
  | { status: "unavailable"; reason: string };

export type SignerTrust =
  | "not_evaluated"
  | "path_validated"
  | "rejected"
  | "indeterminate"
  | (string & {});

export type CertificatePathStatus = "validated" | "rejected" | "indeterminate" | (string & {});

export type RevocationStatus = "not_checked" | "good" | "revoked" | "unknown" | (string & {});

export interface CertificatePathEntry {
  sha256: string;
  subject: string;
}

export interface CertificatePathReport {
  verification_time_unix_seconds: number;
  status: CertificatePathStatus;
  chain: CertificatePathEntry[];
  revocation: RevocationStatus;
  reason?: string;
  matched_anchor_sha256?: string;
  direct_trust_anchor?: boolean;
}

export interface X509CertSummary {
  serial_number?: string | null;
  subject?: string | null;
  subject_cn?: string | null;
  subject_org?: string | null;
  issuer?: string | null;
  issuer_cn?: string | null;
  issuer_org?: string | null;
  authority_hint?: string | null;
  not_before?: string | null;
  not_after?: string | null;
  signature_algorithm?: string | null;
}

export interface EmbeddedCertificate {
  sha256: string;
  matching_key: boolean;
  identity: X509CertSummary;
  public_key_algorithm: string;
  ca?: boolean | null;
  self_issued: boolean;
  key_usage?: string[] | null;
  extended_key_usage: string[];
  policies: string[];
  subject_key_identifier?: string | null;
  authority_key_identifier?: string | null;
  qc_statements?: Record<string, unknown>;
  semantic_identifiers?: Record<string, unknown>[];
  revocation_uris?: Record<string, unknown>;
}

export interface TimestampEvidence {
  check: SignatureCheck;
  generation_time_unix_seconds?: number | null;
  earliest_unix_seconds?: number | null;
  latest_unix_seconds?: number | null;
  certificate_path?: CertificatePathReport | null;
  embedded_certificates?: EmbeddedCertificate[];
}

export interface PdfLtvInfo {
  profile: string;
  dss_certs_count: number;
  dss_crls_count: number;
  dss_ocsps_count: number;
  dss_vri_count: number;
  has_document_timestamp: boolean;
}

export interface PdfSignatureVerification {
  object_id: [number, number];
  sub_filter: string;
  document_timestamp: boolean;
  byte_range: [number, number, number, number] | null;
  signed_revision_end: number | null;
  coverage: PdfCoverage;
  check: SignatureCheck;
  matching_certificate_sha256: string | null;
  embedded_certificates?: EmbeddedCertificate[];
  signer_trust: SignerTrust;
  certificate_path: CertificatePathReport | null;
  historical_certificate_path: CertificatePathReport | null;
  timestamp: TimestampEvidence | null;
  pades_ltv?: PdfLtvInfo;
  signer_name?: string;
  reason?: string;
  location?: string;
  signing_time?: string;
  doc_mdp_permission?: number;
  post_signature_update?: PdfRevisionPostUpdate;
}

export function auditPdfSecurityJson(
  input: ByteInput,
  options?: InitPdfOptions & { audit?: PdfAuditOptions | string },
): Promise<string>;
export function auditPdfSecurity(
  input: ByteInput,
  options?: InitPdfOptions & { audit?: PdfAuditOptions | string },
): Promise<PdfSecurityAuditReport>;

export function disarmPdfJson(
  input: ByteInput,
  options?: InitPdfOptions & { disarm?: PdfDisarmOptions | string },
): Promise<string>;
export function disarmPdf(
  input: ByteInput,
  options?: InitPdfOptions & { disarm?: PdfDisarmOptions | string },
): Promise<PdfDisarmResult>;
export function disarmPdfBytes(
  input: ByteInput,
  options?: InitPdfOptions & { disarm?: PdfDisarmOptions | string },
): Promise<Uint8Array>;

export function embedPdfAttachment(
  pdfBytes: ByteInput,
  payload: ByteInput,
  attachmentOptions: PdfAttachmentOptions | string,
  options?: InitPdfOptions,
): Promise<Uint8Array>;
export function embedPdfXmp(
  pdfBytes: ByteInput,
  xmpBytes: ByteInput,
  options?: InitPdfOptions,
): Promise<Uint8Array>;
export function embedPdfA3Hybrid(
  pdfBytes: ByteInput,
  payload: ByteInput,
  attachmentOptions: PdfAttachmentOptions | string,
  options?: InitPdfOptions & { xmp?: ByteInput },
): Promise<Uint8Array>;

export function trustPresets(options?: InitPdfOptions): Promise<TrustPresetInfo[]>;
export function ecdsaP1363ToDer(
  rawSignature: ByteInput,
  options?: InitPdfOptions,
): Promise<Uint8Array>;

export function verifyPdfSignaturesJson(
  input: Exclude<ByteInput, string>,
  options?: InitPdfOptions & { trust?: PdfTrustVerificationOptions },
): Promise<string>;
export function verifyPdfSignatures(
  input: Exclude<ByteInput, string>,
  options?: InitPdfOptions & { trust?: PdfTrustVerificationOptions },
): Promise<PdfSignatureVerification[]>;

export function preparePadesSignature(
  pdfBytes: ByteInput,
  signerCertDer: ByteInput,
  signOptions?: PadesSignOptions,
  options?: InitPdfOptions & { chainCertsDer?: ByteInput[] },
): Promise<PreparedPadesSignatureHandle>;

export function signPdfPadesWebCrypto(
  pdfBytes: ByteInput,
  params: WebCryptoPadesSignParams,
  options?: InitPdfOptions,
): Promise<Uint8Array>;

export function appendPdfDss(
  pdfBytes: ByteInput,
  dss: PdfDssInput,
  options?: InitPdfOptions,
): Promise<Uint8Array>;

export function preparePdfDocTimestamp(
  pdfBytes: ByteInput,
  docTsOptions?: PdfDocTimestampOptions,
  options?: InitPdfOptions,
): Promise<PreparedDocTimestampHandle>;
