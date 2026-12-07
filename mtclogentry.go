package mtclint

// LintMTCLogEntry lints a TLS-encoded MTCLogEntry, as stored in an issuance
// log. ctx may be nil.
func LintMTCLogEntry(entry []byte, ctx *Context) []Finding {
	var findings []Finding

	// TODO [Info]: Emit the entry type (null_entry or tbs_cert_entry).

	// --- MTC: Log Entries ---

	// TODO [MTC Log Entries]: The MTCLogEntry MUST NOT exceed 65535 bytes.
	// TODO [MTC Log Entries]: extensions MUST parse as
	// MTCLogEntryExtension extensions<0..2^16-1>.
	// TODO [MTC Log Entries]: extensions MUST be in strictly ascending order by
	// extension_type with no duplicates.
	// TODO [MTC Certification Authority Cosigners]: extension_type values MUST
	// be recognized (no types are currently assigned outside private use
	// 0xF000-0xFFFF).
	// TODO [MTC Certification Authority Cosigners]: type MUST be recognized:
	// null_entry (0) or tbs_cert_entry (1).
	// TODO [MTC Log Entries]: null_entry is Empty, so any data after type is
	// malformed.
	// TODO [MTC Log Entries]: For tbs_cert_entry, prepend a SEQUENCE header to
	// tbs_cert_entry_data and append LintTBSCertificateLogEntry findings.

	return findings
}
