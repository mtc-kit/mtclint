package mtclint

// LintCAIssuance lints a DER-encoded MTC CA certificate against certificates
// observed to be issued under its key. ctx may be nil.
func LintCAIssuance(caCert []byte, issued [][]byte, ctx *Context) []Finding {
	var findings []Finding

	// TODO [MTC CA Cosigners; MTC Representing CAs]: The CA cosigner key MUST
	// NOT directly sign TBSCertificate structures: no issued certificate whose
	// issuer is this CA may use a signatureAlgorithm other than id-alg-mtcProof.
	// TODO [CQRP 2.6.2]: MTC CAs MUST NOT issue Subordinate CA certificates;
	// no issued certificate may assert basicConstraints cA TRUE.
	// TODO [CQRP 2.4.3.1]: If any issued certificate's validity exceeds 7 days,
	// the CA certificate's keyUsage MUST assert cRLSign.
	// TODO [CQRP 2.6.2] (ctx.Cosigners): No issued certificate's validity may
	// exceed the issuer's max_cert_lifetime_seconds.
	// TODO [CQRP 2.5.1.2]: Certificates MUST be issued to only one issuance log
	// at a time; log numbers overlapping in notBefore suggest a violation.
	// TODO [CQRP 2.5.1.3]: A new issuance log MUST use the next sequential log
	// number; gaps in observed log numbers suggest a violation.

	return findings
}
