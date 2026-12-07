package mtclint

import (
	"bytes"
	"math/bits"
	"strconv"
	"strings"
)

// CertificateType is the profile of a Merkle Tree certificate.
type CertificateType int

const (
	UnknownCertificateType CertificateType = iota
	Standalone
	LandmarkRelative
)

// DetectCertificateType reports whether a DER-encoded Merkle Tree certificate
// is standalone or landmark-relative. It returns ErrNotMTC if der is not a
// Merkle Tree certificate. ctx may be nil.
//
// A subtree matching a landmark subtree in ctx.Landmarks means
// landmark-relative, as trusted subtrees take precedence over cosignatures in
// MTC "Verifying Certificate Signatures" steps 11-12 (and in BoringSSL's
// VerifyMTC, used by Chrome). Otherwise, a cosignature from the issuing CA or a
// cosigner in ctx.Cosigners means standalone, and no cosignatures means
// landmark-relative. Anything else (e.g. only GREASE cosignatures) is unknown.
func DetectCertificateType(der []byte, ctx *Context) (CertificateType, error) {
	c, err := parseMTCCertificate(der)
	if err != nil {
		return UnknownCertificateType, err
	}
	if ctx == nil {
		ctx = &Context{}
	}
	if ctx.Landmarks != nil && c.hasLandmarkSubtree(ctx.Landmarks) {
		return LandmarkRelative, nil
	}
	for _, s := range c.proof.signatures {
		if bytes.Equal(s.cosignerID, c.issuerCAID) || ctx.Cosigners.recognizes(s.cosignerID) {
			return Standalone, nil
		}
	}
	if len(c.proof.signatures) == 0 {
		return LandmarkRelative, nil
	}
	return UnknownCertificateType, nil
}

// hasLandmarkSubtree reports whether the proof's subtree is a landmark subtree
// containing the certificate's index.
func (c *mtcCertificate) hasLandmarkSubtree(seq *LandmarkSequence) bool {
	serial, ok := c.serialUint64()
	if !ok {
		return false
	}
	index := serial & (1<<48 - 1)
	s := subtree{c.proof.start, c.proof.end}
	if index < s.start || index >= s.end {
		return false
	}
	ls := seq.Landmarks // newest first
	for i := 0; i+1 < len(ls); i++ {
		cur, prev := ls[i], ls[i+1]
		if prev.TreeSize <= index && index < cur.TreeSize {
			left, right := coveringSubtrees(prev.TreeSize, cur.TreeSize)
			return s == left || s == right
		}
	}
	return false
}

type subtree struct{ start, end uint64 }

// coveringSubtrees implements MTC "Selecting Two Subtrees".
func coveringSubtrees(start, end uint64) (left, right subtree) {
	if end-start <= 1 {
		return subtree{start, end}, subtree{end, end}
	}
	last := end - 1
	split := bits.Len64(start^last) - 1
	mask := uint64(1)<<split - 1
	mid := last &^ mask
	leftSplit := bits.Len64(^start & mask)
	leftStart := start &^ (uint64(1)<<leftSplit - 1)
	return subtree{leftStart, mid}, subtree{mid, end}
}

// recognizes reports whether a binary cosigner ID is an issuer or mirror
// base_id in l.
func (l *CosignerList) recognizes(id []byte) bool {
	if l == nil {
		return false
	}
	ascii, ok := relativeOIDString(id)
	if !ok {
		return false
	}
	for _, list := range [][]Cosigner{l.Issuers, l.Mirrors} {
		for _, c := range list {
			if c.BaseID == ascii {
				return true
			}
		}
	}
	return false
}

// relativeOIDString converts RELATIVE-OID contents octets to dotted ASCII.
func relativeOIDString(b []byte) (string, bool) {
	if len(b) == 0 || b[len(b)-1]&0x80 != 0 {
		return "", false
	}
	var sb strings.Builder
	var v uint64
	for _, c := range b {
		if v>>57 != 0 {
			return "", false
		}
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 != 0 {
			continue
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.WriteString(strconv.FormatUint(v, 10))
		v = 0
	}
	return sb.String(), true
}
