package mtclint

// LintLandmarkRelative lints a DER-encoded landmark-relative Merkle Tree
// certificate.
// ctx may be nil, in which case checks needing outside information are skipped.
func LintLandmarkRelative(der []byte, ctx *Context) []Finding {
	findings := lintCertificate(der, ctx)

	// TODO [Info] (ctx.Landmarks): Emit "Landmark-relative MTC detected" with
	// the log number, index, subtree and landmark number.

	// --- MTC: Landmark-Relative Certificates ---

	// TODO [MTC Constructing Landmark-Relative Certificates] (ctx.Landmarks):
	// [start, end) MUST be the landmark subtree of the lowest landmark whose
	// tree size is greater than index, and MUST contain index.
	// TODO [MTC Landmark Tree Sizes] (ctx.Landmarks): [start, end) MUST be one
	// of the two subtrees covering [prev_tree_size, tree_size) for that landmark.
	// TODO [MTC Landmark Tree Sizes] (ctx.Landmarks): The landmark's expiration
	// time MUST be at or after the certificate's notAfter.
	// TODO [MTC Constructing Landmark-Relative Certificates]: Cosignatures are
	// not required; any present (e.g. GREASE) MUST NOT be reported as errors.

	return findings
}
