package soroauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

func testP256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	x, y := elliptic.P256().ScalarBaseMult([]byte{1})
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y},
		D:         big.NewInt(1),
	}
}

func TestSecp256r1SignAndVerify(t *testing.T) {
	key := testP256Key(t)
	payload := sha256.Sum256([]byte("passkey payload"))
	signature, err := SignSecp256r1(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(signature) != Secp256r1SignatureSize {
		t.Fatalf("signature length = %d, want %d", len(signature), Secp256r1SignatureSize)
	}
	_, s, err := ParseSecp256r1Signature(signature)
	if err != nil {
		t.Fatal(err)
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(elliptic.P256().Params().N), 1)) > 0 {
		t.Fatal("SignSecp256r1 returned a high-S signature")
	}
	if err := VerifySecp256r1(&key.PublicKey, payload, signature); err != nil {
		t.Fatalf("VerifySecp256r1: %v", err)
	}

	wrongPayload := sha256.Sum256([]byte("different payload"))
	if err := VerifySecp256r1(&key.PublicKey, wrongPayload, signature); !errors.Is(err, ErrSignatureMismatch) {
		t.Errorf("wrong payload error = %v, want ErrSignatureMismatch", err)
	}
}

func TestSecp256r1RejectsHighSAndMalformedSignatures(t *testing.T) {
	key := testP256Key(t)
	payload := sha256.Sum256([]byte("passkey payload"))
	signature, err := SignSecp256r1(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	r, s, err := ParseSecp256r1Signature(signature)
	if err != nil {
		t.Fatal(err)
	}
	highS := new(big.Int).Sub(elliptic.P256().Params().N, s)
	high := marshalSecp256r1Signature(r, highS)
	if err := VerifySecp256r1(&key.PublicKey, payload, high); !errors.Is(err, ErrSignatureMismatch) {
		t.Errorf("high-S error = %v, want ErrSignatureMismatch", err)
	}
	for _, malformed := range [][]byte{nil, make([]byte, 63), make([]byte, 65)} {
		if _, _, err := ParseSecp256r1Signature(malformed); err == nil {
			t.Errorf("ParseSecp256r1Signature(%d bytes) succeeded", len(malformed))
		}
	}
}

func TestSecp256r1SignatureScValUsesSortedKeysAndFixedEncoding(t *testing.T) {
	key := testP256Key(t)
	payload := sha256.Sum256([]byte("passkey payload"))
	signature, err := SignSecp256r1(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	value, err := Secp256r1SignatureScVal(&key.PublicKey, signature)
	if err != nil {
		t.Fatal(err)
	}
	if value.Type != xdr.ScValTypeScvMap || value.Map == nil || *value.Map == nil {
		t.Fatalf("ScVal = %s, want map", value.Type)
	}
	entries := **value.Map
	if len(entries) != 2 {
		t.Fatalf("map entries = %d, want 2", len(entries))
	}
	if *entries[0].Key.Sym != "public_key" || *entries[1].Key.Sym != "signature" {
		t.Fatalf("map keys = %q, %q, want public_key, signature", *entries[0].Key.Sym, *entries[1].Key.Sym)
	}
	if len(*entries[0].Val.Bytes) != Secp256r1PublicKeySize || len(*entries[1].Val.Bytes) != Secp256r1SignatureSize {
		t.Fatalf("map byte lengths = %d, %d, want %d, %d", len(*entries[0].Val.Bytes), len(*entries[1].Val.Bytes), Secp256r1PublicKeySize, Secp256r1SignatureSize)
	}
}

func TestSecp256r1SignatureScValFromDERMatchesRawEncoding(t *testing.T) {
	key := testP256Key(t)
	payload := sha256.Sum256([]byte("webauthn assertion payload"))
	raw, err := SignSecp256r1(key, payload)
	if err != nil {
		t.Fatalf("signing: %v", err)
	}
	r, s, err := ParseSecp256r1Signature(raw)
	if err != nil {
		t.Fatalf("parsing the raw signature: %v", err)
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatalf("encoding DER: %v", err)
	}

	fromDER, err := Secp256r1SignatureScValFromDER(&key.PublicKey, der)
	if err != nil {
		t.Fatalf("converting the DER signature: %v", err)
	}
	direct, err := Secp256r1SignatureScVal(&key.PublicKey, raw)
	if err != nil {
		t.Fatalf("building the raw signature: %v", err)
	}
	fromDERBytes, err := fromDER.MarshalBinary()
	if err != nil {
		t.Fatalf("marshalling the DER-derived value: %v", err)
	}
	directBytes, err := direct.MarshalBinary()
	if err != nil {
		t.Fatalf("marshalling the raw value: %v", err)
	}
	if !bytes.Equal(fromDERBytes, directBytes) {
		t.Fatal("the DER-derived ScVal differs from the raw encoding")
	}
}

// TestSecp256r1RefusesOutOfRangeAndTrailingBytes covers the two fail-closed
// guarantees ParseSecp256r1Signature and ParseDERECDSASignature state in their
// doc comments but that the length-only malformed cases above do not reach: a
// scalar outside [1, n-1], and a DER value that decodes on a prefix with bytes
// left over. Both are the shapes an attacker controls — a 64-byte signature is
// the right length whatever the scalars are, and `asn1.Unmarshal` succeeds on a
// well-formed prefix — so without these the range check and the trailing-byte
// check could both be deleted with every other test still passing.
func TestSecp256r1RefusesOutOfRangeAndTrailingBytes(t *testing.T) {
	order := elliptic.P256().Params().N

	fixedWidth := func(r, s *big.Int) []byte {
		out := make([]byte, Secp256r1SignatureSize)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	}

	t.Run("fixed width scalars outside the curve order", func(t *testing.T) {
		for name, signature := range map[string][]byte{
			"r is zero":          fixedWidth(big.NewInt(0), big.NewInt(9)),
			"s is zero":          fixedWidth(big.NewInt(9), big.NewInt(0)),
			"both are zero":      fixedWidth(big.NewInt(0), big.NewInt(0)),
			"r equals the order": fixedWidth(order, big.NewInt(9)),
			"s equals the order": fixedWidth(big.NewInt(9), order),
		} {
			t.Run(name, func(t *testing.T) {
				if len(signature) != Secp256r1SignatureSize {
					t.Fatalf("probe is %d bytes, want %d: the point is that the length is right",
						len(signature), Secp256r1SignatureSize)
				}
				if _, _, err := ParseSecp256r1Signature(signature); err == nil {
					t.Error("ParseSecp256r1Signature accepted an out-of-range scalar")
				}
			})
		}
	})

	t.Run("DER scalars outside the curve order", func(t *testing.T) {
		for name, scalars := range map[string][2]*big.Int{
			"r is zero":          {big.NewInt(0), big.NewInt(9)},
			"s is zero":          {big.NewInt(9), big.NewInt(0)},
			"r equals the order": {order, big.NewInt(9)},
			"s equals the order": {big.NewInt(9), order},
			"r is negative":      {big.NewInt(-1), big.NewInt(9)},
		} {
			t.Run(name, func(t *testing.T) {
				der, err := asn1.Marshal(struct{ R, S *big.Int }{scalars[0], scalars[1]})
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := ParseDERECDSASignature(der); err == nil {
					t.Error("ParseDERECDSASignature accepted an out-of-range scalar")
				}
			})
		}
	})

	t.Run("DER with trailing bytes", func(t *testing.T) {
		der, err := asn1.Marshal(struct{ R, S *big.Int }{big.NewInt(7), big.NewInt(9)})
		if err != nil {
			t.Fatal(err)
		}
		// The prefix alone must parse, or this proves nothing about the
		// trailing bytes being what the refusal is about.
		if _, _, err := ParseDERECDSASignature(der); err != nil {
			t.Fatalf("well-formed DER rejected, so the probe below is not isolating trailing bytes: %v", err)
		}
		for name, suffix := range map[string][]byte{
			"one zero byte":     {0x00},
			"two bytes":         {0x00, 0xff},
			"a second SEQUENCE": der,
		} {
			t.Run(name, func(t *testing.T) {
				withTrailing := append(append([]byte{}, der...), suffix...)
				if _, _, err := ParseDERECDSASignature(withTrailing); err == nil {
					t.Errorf("ParseDERECDSASignature accepted %d trailing byte(s)", len(suffix))
				}
			})
		}
	})
}
