package mtclint

// LintStandalone lints a DER-encoded standalone Merkle Tree certificate.
// ctx may be nil, in which case checks needing outside information are skipped.
func LintStandalone(der []byte, ctx *Context) []Finding {
	findings := lintCertificate(der, ctx)

	// TODO [Info]: Emit "Standalone MTC detected" with the log number, index
	// and subtree.

	// --- MTC: Standalone Certificates ---

	// TODO [MTC Standalone Certificates]: signatures is expected to be
	// non-empty, since cosignatures are what authenticate the subtree.
	// TODO [MTC Trusted Cosigners]: signatures SHOULD include a cosignature from
	// the CA cosigner, whose cosigner_id equals the issuer's CA ID.

	// --- CQRP 2.4.5: Criteria for Chrome Usability ---

	// TODO [CQRP 2.4.5]: signatures MUST contain at least 2 valid subtree
	// signatures over the covering subtree.
	// TODO [CQRP 2.4.5]: One cosignature MUST be from the MTC CA Operator's CA
	// cosigner (cosigner_id equals the issuer's CA ID).
	// TODO [CQRP 2.4.5] (ctx.Cosigners): One cosignature MUST be from a
	// Chrome-recognized mirror not operated by or affiliated with the issuer's
	// operator (per operator_history at ctx.Now).
	// TODO [CQRP 3.3] (ctx.Cosigners, ctx.Now): Counted mirrors MUST be in the
	// USABLE state, or FROZEN with the cosignature predating the freeze.
	// TODO [CQRP 2.6.2, 3.1; mtc-tlog Cosigners]: CA and mirror cosigners
	// MUST use ML-DSA-44, so recognized cosignature values MUST be 2420 bytes.
	// mtc-tlog v0.1.0 no longer requires this of other witnesses or mirrors.

	return findings
}
