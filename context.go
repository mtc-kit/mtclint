package mtclint

import (
	"encoding/json"
	"errors"
	"time"
)

// ErrNotImplemented is returned by parsers that are not yet implemented.
var ErrNotImplemented = errors.New("mtclint: not implemented")

// Context supplies optional outside information. Zero-valued fields are
// treated as unknown and the checks that need them are skipped.
type Context struct {
	Entry        []byte            // original TBSCertificateLogEntry (DER)
	LogNumber    uint64            // issuance log number; 0 means unknown
	Index        uint64            // entry index within the log
	CACert       []byte            // MTC CA certificate (DER)
	CosignerKeys map[string][]byte // trust anchor ID (ASCII form) to SubjectPublicKeyInfo (DER)
	Cosigners    *CosignerList     // Chrome cosigners.json
	Landmarks    *LandmarkSequence // issuing log's published landmarks
	Profile      *CertProfile      // CA's machine-readable certificate profile
	Now          time.Time
}

// CosignerList is Chrome's cosigners.json.
type CosignerList struct {
	Timestamp time.Time  `json:"timestamp"`
	Version   string     `json:"version"`
	Issuers   []Cosigner `json:"issuers"`
	Mirrors   []Cosigner `json:"mirrors"`
}

// Cosigner is an issuer (CA cosigner) or mirror entry in cosigners.json.
type Cosigner struct {
	FriendlyName           string           `json:"friendly_name"`
	BaseID                 string           `json:"base_id"`
	BaseURL                string           `json:"base_url"`
	Type                   string           `json:"type"`
	Realm                  string           `json:"realm"`
	KeySHA256              string           `json:"key_sha256"`
	MaxCertLifetimeSeconds int64            `json:"max_cert_lifetime_seconds,omitempty"`
	MinLogNumber           uint64           `json:"min_log_number,omitempty"`
	OperatorHistory        []OperatorPeriod `json:"operator_history"`
	StateHistory           []StatePeriod    `json:"state_history,omitempty"`
}

// OperatorPeriod records when an operator took over a cosigner.
type OperatorPeriod struct {
	Name  string    `json:"name"`
	Start time.Time `json:"operator_start"`
}

// StatePeriod records when a mirror entered a state (e.g. USABLE, FROZEN).
type StatePeriod struct {
	State string    `json:"state"`
	Start time.Time `json:"state_start"`
}

// ParseCosignerList parses Chrome's cosigners.json.
func ParseCosignerList(data []byte) (*CosignerList, error) {
	var l CosignerList
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, err
	}
	return &l, nil
}

// Landmark is one entry of a landmark sequence.
type Landmark struct {
	Number   uint64
	TreeSize uint64
	Expiry   time.Time
}

// LandmarkSequence holds the landmarks from a published landmarks document,
// newest first, ending with at least one expired landmark.
type LandmarkSequence struct {
	Landmarks []Landmark
}

// ParseLandmarks parses the mtc-tlog "Landmarks" text format. Use
// LintLandmarks to report conformance problems in the document.
func ParseLandmarks(doc []byte) (*LandmarkSequence, error) {
	// TODO: Parse the header and "<tree_size> <expiry>" lines into Landmarks.
	return nil, ErrNotImplemented
}

// CertProfile is a CA's machine-readable certificate profile. The CQRP does
// not define a schema yet, so this format is provisional.
type CertProfile struct {
	// TODO: Per field and extension: presence (MUST/MAY/MUST NOT),
	// criticality, permitted values, encodings, ordering and cardinality.
}

// ParseCertProfile parses a CA's machine-readable certificate profile.
func ParseCertProfile(data []byte) (*CertProfile, error) {
	// TODO: Define the profile format and parse it.
	return nil, ErrNotImplemented
}
