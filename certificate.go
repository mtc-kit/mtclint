package mtclint

// lintCertificate applies checks common to standalone and landmark-relative
// Merkle Tree certificates.
func lintCertificate(der []byte, ctx *Context) []Finding {
	var findings []Finding

	// --- MTC: Certificate Format ---

	// TODO [MTC Certificate Malleability]: The TBSCertificate MUST be DER-encoded.
	// TODO [MTC Verifying Certificate Signatures]: Reconstruct the
	// TBSCertificateLogEntry (copy version, issuer, validity, subject,
	// issuerUniqueID, subjectUniqueID and extensions; set
	// subjectPublicKeyAlgorithm and subjectPublicKeyInfoHash from
	// subjectPublicKeyInfo) and append LintTBSCertificateLogEntry findings.
	// TODO [MTC Certificate Format] (ctx.Entry): version, issuer, validity,
	// subject, issuerUniqueID, subjectUniqueID and extensions MUST equal the
	// entry's, and optional fields absent in the entry MUST be absent in the
	// TBSCertificate.
	// TODO [MTC Certificate Format] (ctx.Entry): subjectPublicKeyInfo.algorithm
	// MUST match subjectPublicKeyAlgorithm and the SPKI hash MUST match
	// subjectPublicKeyInfoHash.
	// TODO [MTC Certificate Format; trust-anchor-ids 4.1; CQRP 2.4.3.2]: issuer
	// MUST be the issuance log's CA ID as a PKIX distinguished name.

	// --- MTC: serialNumber ---

	// TODO [MTC Certificate Format; CQRP 2.4.3.2]: serialNumber MUST be positive
	// and at most 2^64-1.
	// TODO [MTC Verifying Certificate Signatures]: log_number (serial >> 48)
	// MUST NOT be zero.
	// TODO [MTC Issuance Logs]: index (serial & (2^48-1)) MUST be less than
	// 2^48-1, since a log holds at most 2^48-1 entries.
	// TODO [MTC Certificate Format] (ctx.LogNumber, ctx.Index): serialNumber
	// MUST equal (log_number << 48) | index.
	// TODO [MTC Relying Party Configuration] (ctx.CACert): serialNumber MUST be
	// within the CA's [minSerial, maxSerial] from its MTCCertificationAuthority
	// extension.
	// TODO [MTC Certificate Format] (ctx.CACert): issuer MUST equal the CA
	// certificate's subject.
	// TODO [CQRP 2.5.1.3] (ctx.Cosigners): log_number below the issuer's
	// min_log_number in cosigners.json will not be trusted by Chrome.
	// TODO [CQRP 2.5.1.3]: log_number MUST NOT exceed 5; Chrome only trusts
	// issuance log numbers 1 through 5.
	// TODO [CQRP Key Sunset] (ctx.Cosigners): If the issuer is FROZEN,
	// serialNumber above its final_serial will not be trusted by Chrome.
	// TODO [CQRP 2.4.3.2]: Do not apply the BR 7.1.2.1 serial number CSPRNG
	// entropy check; MTC CAs are exempt.

	// --- MTC: signature algorithm ---

	// TODO [MTC Certificate Format; CQRP 2.4.3.2]: TBSCertificate.signature
	// MUST be id-alg-mtcProof (1.3.6.1.5.5.7.6.67) with parameters omitted.
	// TODO [MTC Certificate Format; CQRP 2.4.3.2]: Certificate.signatureAlgorithm
	// MUST be id-alg-mtcProof (1.3.6.1.5.5.7.6.67) with parameters omitted.

	// --- MTC: MTCProof (signatureValue) ---

	// TODO [MTC Verifying Certificate Signatures]: signatureValue MUST be a
	// multiple of 8 bits (no unused bits).
	// TODO [MTC Certificate Format]: signatureValue MUST decode as an MTCProof
	// with no ASN.1 wrapping and no trailing data.
	// TODO [MTC Log Entries]: MTCProof.extensions MUST be in strictly ascending
	// order by extension_type with no duplicates.
	// TODO [MTC Certification Authority Cosigners]: MTCProof.extensions MUST NOT
	// contain extension_type values the CA does not recognize (no types are
	// currently assigned outside private use 0xF000-0xFFFF).
	// TODO [MTC Log Entries]: The reconstructed MTCLogEntry (extensions, type,
	// tbs_cert_entry_data) MUST NOT exceed 65535 bytes.
	// TODO [MTC Certificate Format, Definition of a Subtree]: [start, end) MUST
	// be a valid subtree: start <= end and start is a multiple of
	// BIT_CEIL(end - start).
	// TODO [MTC Evaluating a Subtree Inclusion Proof]: start <= index < end.
	// TODO [MTC Subtree Inclusion Proofs]: inclusion_proof length MUST be a
	// multiple of HASH_SIZE.
	// TODO [MTC Evaluating a Subtree Inclusion Proof]: inclusion_proof MUST
	// contain exactly the number of hashes required for index within
	// [start, end) (BIT_WIDTH(fn XOR sn) + POPCOUNT(fn >> l1)).
	// TODO [MTC Certificate Format]: Each Cosignature.cosigner_id MUST be 1-255
	// bytes and encode a valid trust anchor ID.
	// TODO [MTC Certificate Format]: Each cosigner_id MUST be unique.
	// TODO [MTC Certificate Format]: signatures MUST be ordered by cosigner_id:
	// shorter before longer, then lexicographically for equal lengths.
	// TODO [MTC Certificate Format] (ctx.Cosigners, ctx.CosignerKeys):
	// Unrecognized cosigner_ids MAY be GREASE and MUST NOT be reported as errors.
	// TODO [MTC Certificate Format, Signature Format] (ctx.CACert,
	// ctx.CosignerKeys): Recognized cosignatures MUST verify over a
	// CosignedSubtree with timestamp zero; the CA cosigner key is the CA
	// certificate's subjectPublicKeyInfo.
	// TODO (ctx.Cosigners): Before verifying, check each ctx.CosignerKeys
	// entry's SHA-256 against key_sha256 for the cosigner with that base_id.
	// TODO [Info] (ctx.Cosigners): Emit one finding per cosignature, e.g.
	// "Cosignature from Sectigo Log 1 detected" (friendly_name), falling back
	// to the cosigner_id when unrecognized.

	return findings
}
