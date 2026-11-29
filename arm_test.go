package soroauth

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// TestCredentialArmString asserts that String returns the same identifiers
// as EntryInfo.CredentialType so the two cannot disagree.
func TestCredentialArmString(t *testing.T) {
	cases := []struct {
		arm      CredentialArm
		wantType string
	}{
		{ArmSourceAccount, CredentialTypeSourceAccount},
		{ArmAddress, CredentialTypeAddress},
		{ArmAddressV2, CredentialTypeAddressV2},
		{ArmAddressWithDelegates, CredentialTypeAddressWithDelegates},
	}
	for _, tc := range cases {
		if got := tc.arm.String(); got != tc.wantType {
			t.Errorf("CredentialArm(%q).String() = %q, want %q", tc.arm, got, tc.wantType)
		}
	}
}

// TestCredentialArmStringUnknownIsMarked asserts that an unknown arm returns a
// clearly-marked value and not an empty string.
func TestCredentialArmStringUnknownIsMarked(t *testing.T) {
	unknown := CredentialArm("not_a_real_arm")
	got := unknown.String()
	if got == "" {
		t.Error("unknown CredentialArm.String() returned an empty string; want a clearly-marked unknown value")
	}
	if got == string(unknown) {
		t.Errorf("unknown CredentialArm.String() = %q is indistinguishable from the raw value; want a marked unknown", got)
	}
}

// TestCredentialArmStringMatchesInspectCredentialType asserts the String method
// and the inspect report use the same values by cross-checking every arm's
// CredentialTypeName against its String output.
func TestCredentialArmStringMatchesInspectCredentialType(t *testing.T) {
	for arm, behavior := range armBehaviors {
		if arm.String() != behavior.CredentialTypeName() {
			t.Errorf("CredentialArm(%q).String() = %q but ArmBehavior.CredentialTypeName() = %q; they must match",
				arm, arm.String(), behavior.CredentialTypeName())
		}
	}
}

// TestAuthorizedFunctionTypeRoundTrip verifies that every XDR function type
// converts to and from AuthorizedFunctionType without loss.
func TestAuthorizedFunctionTypeRoundTrip(t *testing.T) {
	xdrTypes := []xdr.SorobanAuthorizedFunctionType{
		xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
		xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractHostFn,
		xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractV2HostFn,
	}
	for _, xdrType := range xdrTypes {
		ft, err := FunctionTypeFromXDR(xdrType)
		if err != nil {
			t.Fatalf("FunctionTypeFromXDR(%v) error: %v", xdrType, err)
		}
		got, err := ft.ToXDR()
		if err != nil {
			t.Fatalf("AuthorizedFunctionType(%q).ToXDR() error: %v", ft, err)
		}
		if got != xdrType {
			t.Errorf("round-trip %v → %q → %v; want the original value", xdrType, ft, got)
		}
	}
}

// TestAuthorizedFunctionTypeFromXDRUnknown asserts that an unrecognised XDR
// function type returns ErrUnsupportedFunctionType (fail-closed, not a zero
// value).
func TestAuthorizedFunctionTypeFromXDRUnknown(t *testing.T) {
	_, err := FunctionTypeFromXDR(xdr.SorobanAuthorizedFunctionType(999))
	if err == nil {
		t.Error("expected ErrUnsupportedFunctionType for unknown XDR type, got nil")
	}
	if !errors.Is(err, ErrUnsupportedFunctionType) {
		t.Errorf("got error %v, want it to wrap ErrUnsupportedFunctionType", err)
	}
}

// TestAuthorizedFunctionTypeToXDRUnknown asserts that an unrecognised string
// returns ErrUnsupportedFunctionType.
func TestAuthorizedFunctionTypeToXDRUnknown(t *testing.T) {
	ft := AuthorizedFunctionType("not_a_real_type")
	_, err := ft.ToXDR()
	if err == nil {
		t.Error("expected ErrUnsupportedFunctionType for unknown AuthorizedFunctionType, got nil")
	}
	if !errors.Is(err, ErrUnsupportedFunctionType) {
		t.Errorf("got error %v, want it to wrap ErrUnsupportedFunctionType", err)
	}
}

// TestAuthorizedFunctionTypeCoversAllXDRValues asserts that every value in the
// SDK's SorobanAuthorizedFunctionType enum has a corresponding constant here.
// This test fails if the SDK gains a new function type with no constant in this
// package.
func TestAuthorizedFunctionTypeCoversAllXDRValues(t *testing.T) {
	// Enumerate XDR values by probing ValidEnum; the SDK-generated ValidEnum
	// returns true for every defined value and false otherwise.
	var sample xdr.SorobanAuthorizedFunctionType
	uncovered := 0
	for i := int32(0); i <= 100; i++ {
		if !sample.ValidEnum(i) {
			continue
		}
		xdrVal := xdr.SorobanAuthorizedFunctionType(i)
		_, err := FunctionTypeFromXDR(xdrVal)
		if err != nil {
			t.Errorf("XDR SorobanAuthorizedFunctionType value %d is valid in the SDK but has no AuthorizedFunctionType constant", i)
			uncovered++
		}
	}
	if uncovered > 0 {
		t.Logf("add constants for the %d uncovered function type(s) above", uncovered)
	}
}

// TestCredentialArmStringFormats asserts %v and %s route through String, which
// is the point of declaring the method: a CredentialArm printed in a log or an
// error must never render as a bare string that reads like a real arm, and a
// zero arm must render as unknown("") rather than as an empty string.
func TestCredentialArmStringFormats(t *testing.T) {
	cases := []struct {
		arm  CredentialArm
		want string
	}{
		{ArmSourceAccount, CredentialTypeSourceAccount},
		{ArmAddress, CredentialTypeAddress},
		{ArmAddressV2, CredentialTypeAddressV2},
		{ArmAddressWithDelegates, CredentialTypeAddressWithDelegates},
		{CredentialArm(""), `unknown("")`},
		{CredentialArm("address_v3"), `unknown("address_v3")`},
	}
	for _, tc := range cases {
		if got := fmt.Sprintf("%v", tc.arm); got != tc.want {
			t.Errorf("%%v of CredentialArm(%q) = %q, want %q", string(tc.arm), got, tc.want)
		}
		if got := fmt.Sprintf("%s", tc.arm); got != tc.want {
			t.Errorf("%%s of CredentialArm(%q) = %q, want %q", string(tc.arm), got, tc.want)
		}
	}
}

// TestCredentialArmStringMatchesInspect ties String to Inspect: for every
// credentials type the SDK's enum accepts, the arm's String must equal the
// credential_type Inspect reports for a real entry of that type. This goes
// through Inspect itself rather than through CredentialTypeName, so the two
// vocabularies cannot drift apart, and a new arm in the SDK with no arm here
// fails rather than printing as unknown.
func TestCredentialArmStringMatchesInspect(t *testing.T) {
	var credentialsType xdr.SorobanCredentialsType
	checked := 0
	for v := int32(-16); v < 1024; v++ {
		if !credentialsType.ValidEnum(v) {
			continue
		}
		armType := xdr.SorobanCredentialsType(v)
		t.Run(armType.String(), func(t *testing.T) {
			arm := credentialTypeToArm(armType)
			if arm == "" {
				t.Fatalf("credentials type %v has no CredentialArm", armType)
			}
			info, err := Inspect(entryForArm(t, armType, 42))
			if err != nil {
				t.Fatalf("Inspect returned an unexpected error: %v", err)
			}
			if got := arm.String(); got != info.CredentialType {
				t.Errorf("%v: String() = %q, Inspect reports %q", armType, got, info.CredentialType)
			}
		})
		checked++
	}
	if checked != len(armBehaviors) {
		t.Errorf("checked %d SDK credentials types, but %d arms are defined", checked, len(armBehaviors))
	}
}
