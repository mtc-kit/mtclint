package mtclint

import (
	"encoding/asn1"
	"errors"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// ErrNotMTC is returned when a certificate's signatureAlgorithm is not
// id-alg-mtcProof.
var ErrNotMTC = errors.New("mtclint: not a Merkle Tree certificate")

var (
	errMalformedCertificate = errors.New("mtclint: malformed certificate")
	errMalformedProof       = errors.New("mtclint: malformed MTCProof")
)

var (
	oidMTCProof      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}
	oidTrustAnchorID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 25, 3}
)

const tagRelativeOID = cbasn1.Tag(13)

type mtcCertificate struct {
	issuerCAID []byte // nil if the issuer is not a CA ID distinguished name
	serial     []byte // INTEGER contents octets, as encoded
	proof      mtcProof
}

type mtcProof struct {
	extensions     []byte
	start, end     uint64
	inclusionProof []byte
	signatures     []cosignature
}

type cosignature struct {
	cosignerID []byte
	signature  []byte
}

func parseMTCCertificate(der []byte) (*mtcCertificate, error) {
	input := cryptobyte.String(der)
	var cert, tbs, sigAlg, serial, issuer cryptobyte.String
	if !input.ReadASN1(&cert, cbasn1.SEQUENCE) || !input.Empty() ||
		!cert.ReadASN1(&tbs, cbasn1.SEQUENCE) ||
		!cert.ReadASN1(&sigAlg, cbasn1.SEQUENCE) {
		return nil, errMalformedCertificate
	}
	var alg asn1.ObjectIdentifier
	if !sigAlg.ReadASN1ObjectIdentifier(&alg) {
		return nil, errMalformedCertificate
	}
	if !alg.Equal(oidMTCProof) {
		return nil, ErrNotMTC
	}
	var sigValue asn1.BitString
	if !cert.ReadASN1BitString(&sigValue) || !cert.Empty() {
		return nil, errMalformedCertificate
	}
	if !tbs.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific()) ||
		!tbs.ReadASN1(&serial, cbasn1.INTEGER) ||
		!tbs.SkipASN1(cbasn1.SEQUENCE) || // signature
		!tbs.ReadASN1(&issuer, cbasn1.SEQUENCE) ||
		!tbs.SkipASN1(cbasn1.SEQUENCE) || // validity
		!tbs.SkipASN1(cbasn1.SEQUENCE) || // subject
		!tbs.SkipASN1(cbasn1.SEQUENCE) || // subjectPublicKeyInfo
		!tbs.SkipOptionalASN1(cbasn1.Tag(1).ContextSpecific()) ||
		!tbs.SkipOptionalASN1(cbasn1.Tag(2).ContextSpecific()) ||
		!tbs.SkipOptionalASN1(cbasn1.Tag(3).Constructed().ContextSpecific()) ||
		!tbs.Empty() {
		return nil, errMalformedCertificate
	}
	if sigValue.BitLength%8 != 0 {
		return nil, errMalformedProof
	}
	proof, err := parseMTCProof(sigValue.Bytes)
	if err != nil {
		return nil, err
	}
	return &mtcCertificate{
		issuerCAID: caIDFromName(issuer),
		serial:     serial,
		proof:      *proof,
	}, nil
}

// serialUint64 returns the serial number if it is in [0, 2^64-1].
func (c *mtcCertificate) serialUint64() (uint64, bool) {
	b := c.serial
	if len(b) == 0 || b[0]&0x80 != 0 {
		return 0, false
	}
	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) > 8 {
		return 0, false
	}
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	return v, true
}

// caIDFromName returns the binary trust anchor ID from a CA ID distinguished
// name (trust-anchor-ids Section 4.1), or nil.
func caIDFromName(name cryptobyte.String) []byte {
	var rdn, atv cryptobyte.String
	var oid asn1.ObjectIdentifier
	var id []byte
	if !name.ReadASN1(&rdn, cbasn1.SET) || !name.Empty() ||
		!rdn.ReadASN1(&atv, cbasn1.SEQUENCE) || !rdn.Empty() ||
		!atv.ReadASN1ObjectIdentifier(&oid) || !oid.Equal(oidTrustAnchorID) ||
		!atv.ReadASN1Bytes(&id, tagRelativeOID) || !atv.Empty() {
		return nil
	}
	return id
}

func parseMTCProof(b []byte) (*mtcProof, error) {
	s := cryptobyte.String(b)
	var p mtcProof
	var extensions, inclusionProof, sigs cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&extensions) ||
		!s.ReadUint48(&p.start) || !s.ReadUint48(&p.end) ||
		!s.ReadUint16LengthPrefixed(&inclusionProof) ||
		!s.ReadUint24LengthPrefixed(&sigs) || !s.Empty() {
		return nil, errMalformedProof
	}
	p.extensions, p.inclusionProof = extensions, inclusionProof
	for !sigs.Empty() {
		var id, sig cryptobyte.String
		if !sigs.ReadUint8LengthPrefixed(&id) || id.Empty() ||
			!sigs.ReadUint16LengthPrefixed(&sig) {
			return nil, errMalformedProof
		}
		p.signatures = append(p.signatures, cosignature{cosignerID: id, signature: sig})
	}
	return &p, nil
}
