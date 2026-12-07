package mtclint

import (
	"encoding/asn1"
	"errors"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	testCAID       = []byte{0x81, 0xfd, 0x59, 0x01} // 32473.1
	testMirrorID   = []byte{0x81, 0xfd, 0x59, 0x03} // 32473.3
	testGREASEID   = []byte{0x81, 0xfd, 0x59, 0x7f}
	oidECDSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

func encodeProof(p mtcProof) []byte {
	b := cryptobyte.NewBuilder(nil)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(p.extensions) })
	b.AddUint48(p.start)
	b.AddUint48(p.end)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(p.inclusionProof) })
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, s := range p.signatures {
			b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(s.cosignerID) })
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(s.signature) })
		}
	})
	return b.BytesOrPanic()
}

func buildCert(t *testing.T, alg asn1.ObjectIdentifier, index uint64, proof []byte) []byte {
	t.Helper()
	algID := func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(alg) })
	}
	empty := func(b *cryptobyte.Builder) { b.AddASN1(cbasn1.SEQUENCE, func(*cryptobyte.Builder) {}) }
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) { b.AddASN1Int64(2) })
			b.AddASN1Uint64(1<<48 | index)
			algID(b)
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddASN1ObjectIdentifier(oidTrustAnchorID)
						b.AddASN1(tagRelativeOID, func(b *cryptobyte.Builder) { b.AddBytes(testCAID) })
					})
				})
			})
			empty(b) // validity
			empty(b) // subject
			empty(b) // subjectPublicKeyInfo
		})
		algID(b)
		b.AddASN1BitString(proof)
	})
	der, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCoveringSubtrees(t *testing.T) {
	tests := []struct {
		start, end  uint64
		left, right subtree
	}{
		{5, 13, subtree{4, 8}, subtree{8, 13}},
		{7, 9, subtree{7, 8}, subtree{8, 9}},
		{0, 9, subtree{0, 8}, subtree{8, 9}},
		{3, 4, subtree{3, 4}, subtree{4, 4}},
		{3, 3, subtree{3, 3}, subtree{3, 3}},
	}
	for _, tt := range tests {
		left, right := coveringSubtrees(tt.start, tt.end)
		if left != tt.left || right != tt.right {
			t.Errorf("coveringSubtrees(%d, %d) = %v, %v; want %v, %v", tt.start, tt.end, left, right, tt.left, tt.right)
		}
	}
}

func TestDetectCertificateType(t *testing.T) {
	sig := func(id []byte) cosignature { return cosignature{cosignerID: id, signature: []byte{1, 2, 3}} }
	landmarks := &LandmarkSequence{Landmarks: []Landmark{
		{Number: 2, TreeSize: 13},
		{Number: 1, TreeSize: 5},
		{Number: 0, TreeSize: 0},
	}}
	tests := []struct {
		name  string
		index uint64
		proof mtcProof
		ctx   *Context
		want  CertificateType
	}{
		{"no cosignatures", 6, mtcProof{start: 4, end: 8}, nil, LandmarkRelative},
		{"CA cosignature", 6, mtcProof{start: 6, end: 7, signatures: []cosignature{sig(testCAID)}}, nil, Standalone},
		{"GREASE only", 6, mtcProof{start: 6, end: 7, signatures: []cosignature{sig(testGREASEID)}}, nil, UnknownCertificateType},
		{"recognized mirror", 6, mtcProof{start: 6, end: 7, signatures: []cosignature{sig(testMirrorID)}},
			&Context{Cosigners: &CosignerList{Mirrors: []Cosigner{{BaseID: "32473.3"}}}}, Standalone},
		{"landmark subtree with GREASE", 6, mtcProof{start: 4, end: 8, signatures: []cosignature{sig(testGREASEID)}},
			&Context{Landmarks: landmarks}, LandmarkRelative},
		{"non-landmark subtree with CA cosignature", 6, mtcProof{start: 6, end: 7, signatures: []cosignature{sig(testCAID)}},
			&Context{Landmarks: landmarks}, Standalone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DetectCertificateType(buildCert(t, oidMTCProof, tt.index, encodeProof(tt.proof)), tt.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDetectCertificateTypeErrors(t *testing.T) {
	proof := encodeProof(mtcProof{start: 0, end: 1})
	if _, err := DetectCertificateType(buildCert(t, oidECDSASHA256, 0, proof), nil); !errors.Is(err, ErrNotMTC) {
		t.Errorf("non-MTC certificate: got %v, want ErrNotMTC", err)
	}
	if _, err := DetectCertificateType(buildCert(t, oidMTCProof, 0, append(proof, 0)), nil); !errors.Is(err, errMalformedProof) {
		t.Errorf("trailing proof data: got %v, want errMalformedProof", err)
	}
	if _, err := DetectCertificateType([]byte{0x30, 0x00}, nil); err == nil {
		t.Error("empty SEQUENCE: got nil error")
	}
}
