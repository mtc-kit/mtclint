// Package mtclint lints Merkle Tree Certificates (standalone and
// landmark-relative), MTC CA certificates, and TBSCertificateLogEntry structures against
// draft-ietf-plants-merkle-tree-certs ("MTC") and the Chrome Quantum-resistant
// Root Program policy ("CQRP").
package mtclint

// Severity indicates how serious a Finding is.
type Severity int

const (
	Info Severity = iota // informational, e.g. "Standalone MTC detected"
	Notice
	Warning // SHOULD / SHOULD NOT / RECOMMENDED violations
	Error   // MUST / MUST NOT / SHALL violations
)

// Source identifies the document a requirement comes from.
type Source string

const (
	SourceMTC  Source = "draft-ietf-plants-merkle-tree-certs"
	SourceCQRP Source = "Chrome Quantum-resistant Root Program Policy"
)

// Finding is a single lint result. Info findings may leave Source and Section
// empty.
type Finding struct {
	Severity Severity
	Source   Source
	Section  string
	Message  string
}
