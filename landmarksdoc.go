package mtclint

// LintLandmarks lints a published landmarks document (mtc-tlog "Landmarks"),
// served at <CA prefix URL>/<log number>/landmarks. ctx may be nil;
// time-based checks use ctx.Now.
func LintLandmarks(doc []byte, ctx *Context) []Finding {
	var findings []Finding

	// TODO [Info]: Emit latest_landmark and the number of active landmarks.

	// --- mtc-tlog: Landmarks ---

	// TODO [mtc-tlog Landmarks]: Every line, including the last, MUST be
	// terminated by a newline (U+000A).
	// TODO [mtc-tlog Landmarks]: The document MUST NOT contain extraneous
	// whitespace or lines.
	// TODO [mtc-tlog Landmarks; MTC Conventions]: Every integer is expected to be
	// a decimal representation with no leading zeros (except "0" itself);
	// mtc-tlog does not define "decimal integer".
	// TODO [mtc-tlog Landmarks]: The header line MUST be a single integer,
	// latest_landmark, at most 2^48-1.
	// TODO [mtc-tlog Landmarks]: Each following line MUST be
	// "<tree_size> <expiry>" separated by a single space (U+0020).
	// TODO [mtc-tlog Landmarks]: Each tree size MUST be at most 2^48-1.
	// TODO [mtc-tlog Landmarks]: There MUST NOT be more than
	// latest_landmark + 1 landmark lines.
	// TODO [mtc-tlog Landmarks]: Tree sizes MUST be strictly decreasing.
	// TODO [mtc-tlog Landmarks]: Expiration times MUST be monotonically
	// decreasing.
	// TODO [mtc-tlog Landmarks] (ctx.Now): At least one expiration time
	// MUST be before now.
	// TODO [mtc-tlog Landmarks] (ctx.Now): The document MUST have
	// num_active_landmarks + 1 lines, so only the last is expired at publishing
	// time; a later ctx.Now may see more expired.
	// TODO [MTC Landmark Tree Sizes]: If the document reaches landmark zero, its
	// tree size and expiry MUST both be zero.

	// --- CQRP 2.6.2: CA Cosigner Key Use ---

	// TODO [CQRP 2.6.2] (ctx.CACert, ctx.Cosigners, ctx.Now): Active landmarks
	// were allocated within one max_cert_lifetime, so there MUST NOT be more
	// than 220 (max_cert_lifetime up to 7 days) or 370 (up to 47 days).
	// TODO [CQRP 2.6.2] (ctx.CACert, ctx.Cosigners): Landmarks SHOULD be
	// generated approximately every hour (max_cert_lifetime up to 7 days) or
	// every 4 hours (over 7 days), visible as gaps between expiry times.

	// --- mtc-tlog: Landmarks (HTTP) ---

	// TODO [mtc-tlog Landmarks]: When fetched over HTTP, the content
	// type MUST be "text/plain; charset=utf-8" (requires the HTTP response).

	return findings
}
