package mtclint

// LintCertificatePair lints a standalone certificate and the landmark-relative
// certificate derived from the same TBSCertificateLogEntry. ctx may be nil.
func LintCertificatePair(standalone, landmarkRelative []byte, ctx *Context) []Finding {
	findings := LintStandalone(standalone, ctx)
	findings = append(findings, LintLandmarkRelative(landmarkRelative, ctx)...)

	// TODO [CQRP 2.4.3.2; MTC Constructing Landmark-Relative Certificates]: Both
	// certificates MUST derive from the same TBSCertificateLogEntry, so their
	// TBSCertificates MUST be byte-for-byte identical.
	// TODO [MTC Certificate Format]: Both MTCProofs MUST carry identical
	// extensions, since both contain the same log entry's extensions.
	// TODO [MTC Constructing Landmark-Relative Certificates]: The
	// landmark-relative subtree is expected to differ from the standalone one;
	// both MUST contain index.

	return findings
}
