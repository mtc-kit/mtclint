package mtclint

// LintCACertificate lints a DER-encoded Merkle Tree CA (CA cosigner) certificate.
// ctx may be nil, in which case checks needing outside information are skipped.
func LintCACertificate(der []byte, ctx *Context) []Finding {
	var findings []Finding

	// TODO [Info]: Emit "MTC CA certificate detected" with the CA ID and
	// [minSerial, maxSerial], plus the issuer's friendly_name from ctx.Cosigners.

	// --- MTC: Representing Certification Authorities ---

	// TODO [MTC Representing CAs; RFC 5280]: Fields and extensions not covered
	// below MUST follow RFC 5280 unmodified.
	// TODO [MTC Representing CAs; trust-anchor-ids 4.1]: subject MUST be the CA
	// ID as a PKIX distinguished name: exactly one RDN containing exactly one
	// AttributeTypeAndValue of type id-rdna-trustAnchorID (1.3.6.1.5.5.7.25.3).
	// TODO [trust-anchor-ids 4.1]: The subject attribute value MUST be a RELATIVE-OID
	// (tag 0x0d) containing the trust anchor ID, minimally encoded.
	// TODO [MTC Relying Party Configuration / trust-anchor-ids Section 4]: The
	// CA ID binary representation MUST NOT exceed 32 bytes.
	// TODO [MTC Representing CAs] (ctx.Cosigners): subjectPublicKeyInfo MUST be
	// the CA cosigner's key: its SHA-256 MUST equal key_sha256 of the issuer
	// whose base_id equals the subject CA ID.
	// TODO [MTC Representing CAs]: The subject key identifier, if present,
	// SHOULD equal the CA ID's binary representation.
	// TODO [MTC Representing CAs]: keyUsage MUST be present and assert keyCertSign.
	// TODO [MTC Representing CAs]: basicConstraints MUST be present with cA TRUE.
	// TODO [MTC Representing CAs]: The certificate SHOULD NOT be self-signed;
	// a trust anchor SHOULD be an unsigned certificate (RFC 9925).

	// --- MTC: Merkle Tree CA extension ---

	// TODO [MTC Representing CAs]: The Merkle Tree CA extension
	// (id-pe-mtcCertificationAuthority-SHA256, 1.3.6.1.5.5.7.1.38) MUST be present.
	// TODO [MTC Representing CAs]: The Merkle Tree CA extension MUST be critical.
	// TODO [MTC Representing CAs]: The extension value MUST be a DER-encoded
	// MTCCertificationAuthority SEQUENCE { sigAlg, minSerial, maxSerial } with no
	// trailing data.
	// TODO [MTC Representing CAs]: minSerial and maxSerial MUST each be in
	// [2^48, 2^64-1].
	// TODO [MTC Revoked Ranges]: minSerial is expected to be <= maxSerial;
	// otherwise every serial number is revoked.
	// TODO [MTC Representing CAs, Signature Algorithms]: sigAlg MUST be the CA
	// cosigner's signature algorithm, consistent with subjectPublicKeyInfo, and
	// MUST fully specify its parameters.

	// --- mtc-tlog ---

	// TODO [mtc-tlog Parameters; CQRP 2.4.3.1, 2.5.1.1]: CQRP requires
	// conformance to mtc-tlog, so the prefix URLs extension
	// (id-mtcTlogPrefixURLs, 1.3.6.1.4.1.64829.2.2) is expected to be present.
	// TODO [mtc-tlog Parameters]: The prefix URLs extension MUST be non-critical.
	// TODO [mtc-tlog Parameters]: The prefix URLs extension value MUST be a
	// DER-encoded SEQUENCE SIZE (1..MAX) OF IA5String, each a CA prefix URL.
	// TODO [mtc-tlog Parameters]: If the prefix URLs extension is present, the
	// Merkle Tree CA extension MUST be id-pe-mtcCertificationAuthority-SHA256.
	// TODO [mtc-tlog Cosigners]: If the prefix URLs extension is present,
	// subjectPublicKeyInfo and sigAlg MUST be ML-DSA-44.

	// --- CQRP 2.4.3.1: MTC CA Cosigner Certificate Profile ---

	// TODO [CQRP 2.4.3.1, 2.6.2]: subjectPublicKeyInfo MUST be ML-DSA-44
	// (2.16.840.1.101.3.4.3.17).
	// TODO [CQRP 2.4.3.1]: ML-DSA parameters MUST be absent and the
	// AlgorithmIdentifier MUST be byte-for-byte 300b0609608648016503040311.
	// TODO [CQRP 2.4.3.1]: HashML-DSA MUST NOT be used.
	// TODO [CQRP 2.4.3.1]: sigAlg in the Merkle Tree CA extension MUST be
	// ML-DSA-44 with parameters absent.
	// TODO [CQRP 2.4.3.1]: keyUsage MUST be critical.
	// TODO [CQRP 2.4.3.1]: keyUsage MUST assert cRLSign.
	// TODO [CQRP 2.4.3.1]: Do not apply the BR 6.1.5 and 7.1.3 algorithm and key
	// size checks to ML-DSA keys; MTC CA Operators are exempt.

	return findings
}
