package mtclint

// LintTBSCertificateLogEntry lints a DER-encoded TBSCertificateLogEntry,
// including its outer SEQUENCE tag and length (the contents of a PEM
// "TBS CERTIFICATE LOG ENTRY" block). To lint tbs_cert_entry_data
// from an MTCLogEntry, use LintMTCLogEntry. ctx may be nil.
func LintTBSCertificateLogEntry(der []byte, ctx *Context) []Finding {
	var findings []Finding

	// --- MTC: Log Entries ---

	// TODO [MTC Log Entries]: The TBSCertificateLogEntry MUST be DER-encoded and
	// parse as SEQUENCE { version, issuer, validity, subject,
	// subjectPublicKeyAlgorithm, subjectPublicKeyInfoHash, issuerUniqueID,
	// subjectUniqueID, extensions } with no trailing data.
	// TODO [MTC Log Entries]: version, validity, subject, issuerUniqueID,
	// subjectUniqueID and extensions MUST follow RFC 5280 Section 4.1.2 semantics
	// (e.g. version MUST be v3 when extensions are present; unique IDs only in v2/v3).
	// TODO [MTC Log Entries]: subjectPublicKeyAlgorithm MUST be constructed
	// identically to the algorithm field of a SubjectPublicKeyInfo (RFC 5280 4.1.2.7).
	// TODO [MTC Log Entries]: subjectPublicKeyInfoHash length MUST equal
	// HASH_SIZE of the CA's hash function (32 bytes for
	// id-pe-mtcCertificationAuthority-SHA256).
	// TODO [MTC Log Entries] (ctx.CACert): issuer MUST equal the CA
	// certificate's subject.

	// --- MTC: Certification Authority Identifiers ---

	// TODO [MTC Log Entries; trust-anchor-ids 4.1]: issuer MUST be the CA ID as a
	// PKIX distinguished name: exactly one RDN containing exactly one
	// AttributeTypeAndValue of type id-rdna-trustAnchorID (1.3.6.1.5.5.7.25.3).
	// TODO [trust-anchor-ids 4.1]: The issuer attribute value MUST be a RELATIVE-OID
	// (tag 0x0d) containing the trust anchor ID, minimally encoded.
	// TODO [MTC Relying Party Configuration / trust-anchor-ids Section 4]: The
	// CA ID binary representation MUST NOT exceed 32 bytes.

	// --- MTC: issuer alternative name (Log Entries) ---

	// TODO [MTC Log Entries]: If present, the issuerAltName extension MUST be
	// marked non-critical.
	// TODO [MTC Log Entries]: IssuerAltName MUST contain a single GeneralName of
	// type directoryName.
	// TODO [MTC Log Entries]: The directoryName Name MUST use the rdnSequence CHOICE.
	// TODO [MTC Log Entries]: Each RelativeDistinguishedName in the directoryName
	// MUST contain a single AttributeTypeAndValue.

	// --- CQRP 2.4.3.2: Subscriber TLS Server Authentication Certificate Profile ---

	// TODO [CQRP 2.3.1, 2.4.3.2]: The entry MUST comply with the Baseline
	// Requirements Subscriber (Server) Certificate Profile (BR 7.1.2.7), except
	// where modified by the CQRP (serial number entropy, signature algorithm).
	// TODO [CQRP 2.4.3.2]: issuer MUST be defined in accordance with the MTC
	// specification (see CA ID checks above).
	// TODO [CQRP 2.4.3.2]: subjectPublicKeyAlgorithm MUST be a BR-permitted
	// algorithm or ML-DSA-44 (2.16.840.1.101.3.4.3.17), ML-DSA-65
	// (2.16.840.1.101.3.4.3.18) or ML-DSA-87 (2.16.840.1.101.3.4.3.19).
	// TODO [CQRP 2.4.3.2]: ML-DSA AlgorithmIdentifier parameters MUST be absent
	// and the encoding MUST be byte-for-byte one of 300b0609608648016503040311,
	// 300b0609608648016503040312 or 300b0609608648016503040313.
	// TODO [CQRP 2.4.3.2]: HashML-DSA MUST NOT be used.
	// TODO [CQRP 2.4.3.2]: subject MUST be empty if certificatePolicies asserts
	// domain-validated (2.23.140.1.2.1).
	// TODO [CQRP 2.4.3.2]: certificatePolicies MUST be present and non-critical.
	// TODO [CQRP 2.4.3.2]: certificatePolicies MUST include the policyIdentifier
	// field and MUST assert a BR Reserved Certificate Policy Identifier.
	// TODO [CQRP 2.4.3.2]: certificatePolicies SHOULD only assert 2.23.140.1.2.1.
	// TODO [CQRP 2.4.3.2]: keyUsage MUST be present and critical.
	// TODO [CQRP 2.4.3.2]: keyUsage MUST only assert digitalSignature.
	// TODO [CQRP 2.4.3.2] (needs the first CA cosigner checkpoint signing time):
	// notBefore MUST be no more than 24 hours before, and not after, the first
	// checkpoint signature that includes the entry.
	// TODO [CQRP 2.4.3.2]: extKeyUsage MUST be present and non-critical.
	// TODO [CQRP 2.4.3.2]: extKeyUsage MUST only include id-kp-serverAuth
	// (1.3.6.1.5.5.7.3.1).
	// TODO [CQRP 2.4.3.2]: If present, issuerAltName MUST be non-critical.
	// TODO [CQRP 2.4.3.2]: issuerAltName MUST be encoded as a directoryName;
	// other GeneralName types MUST NOT be used.
	// TODO [CQRP 2.4.3.2]: issuerAltName directoryName SHOULD use only
	// organizationName and/or commonName attributes.
	// TODO [CQRP 2.4.3.2]: The Signed Certificate Timestamp List extension
	// (1.3.6.1.4.1.11129.2.4.2) MUST NOT be present.

	// --- CQRP: other subscriber constraints ---

	// TODO [CQRP 2.6.2]: MTC CAs MUST NOT issue Subordinate CA certificates;
	// basicConstraints cA MUST NOT be TRUE.
	// TODO [CQRP 2.4.3.2, 2.6.2]: notAfter - notBefore MUST NOT exceed 47 days.
	// TODO [CQRP 2.4.3.2, 2.6.2] (ctx.Cosigners): notAfter - notBefore MUST NOT
	// exceed the issuer's max_cert_lifetime_seconds (7 days for Active CA
	// Cosigner #1).
	// TODO [CQRP 2.3.2] (ctx.Profile): Fields and extensions not enumerated in
	// the CA's published certificate profile MUST NOT be present.
	// TODO [CQRP 2.4.4] (ctx.Profile): Pre-issuance linting SHOULD block entries
	// that do not conform to the certificate profile in effect at issuance.

	return findings
}
