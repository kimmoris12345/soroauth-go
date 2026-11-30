package wasmcore

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestOfflinePageFixtureSignsWithAPasskey is the Go-side proof of what the
// browser offline test does: take the fixture entry the page ships with, write
// a passkey signature onto its credential node, and require that to succeed.
//
// It exists because the page previously used a classic-account vector, and
// AuthorizeEntry's entry validation refuses a passkey signature on a G… node:
// the host's check_account_authentication requires an ed25519 signature vector
// there. That failure only showed up in the Playwright job, which is
// paths-filtered and so can go red invisibly; this keeps it in `vet and test`.
func TestOfflinePageFixtureSignsWithAPasskey(t *testing.T) {
	const fixture = "../../testdata/vectors/v2_contract_address_testnet.json"
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatalf("reading the page's fixture: %v", err)
	}
	var vector struct {
		UnsignedEntryXDR  string `json:"unsigned_entry_xdr"`
		NetworkPassphrase string `json:"network_passphrase"`
		ValidUntilLedger  uint32 `json:"valid_until_ledger"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatalf("decoding the fixture: %v", err)
	}

	// The address the page targets, as offline.test.mjs spells it.
	const wallet = "CBNVN6AYJAVSVCYE3JYKEAZMYRVYEYWRFYXENVJLFXO534GUIW6BD7OT"
	if !strings.HasPrefix(wallet, "C") {
		t.Fatalf("the page's wallet address %q is not a contract; a passkey authenticates a smart account", wallet)
	}

	// A real passkey signature, taken from the committed passkey vector rather
	// than invented, so the key is a valid P-256 point.
	passkeyRaw, err := os.ReadFile("../../testdata/vectors/passkey/passkey_signature_map_typical.json")
	if err != nil {
		t.Fatalf("reading the passkey vector: %v", err)
	}
	var passkey struct {
		PublicKeyHex string `json:"public_key_hex"`
		SignatureHex string `json:"signature_hex"`
	}
	if err := json.Unmarshal(passkeyRaw, &passkey); err != nil {
		t.Fatalf("decoding the passkey vector: %v", err)
	}
	sig, err := PasskeySignature(passkey.PublicKeyHex, passkey.SignatureHex)
	if err != nil {
		t.Fatalf("PasskeySignature: %v", err)
	}

	signed, err := WriteSignature(vector.UnsignedEntryXDR, vector.ValidUntilLedger, vector.NetworkPassphrase, wallet, sig)
	if err != nil {
		t.Fatalf("WriteSignature onto the page's fixture: %v", err)
	}
	if signed == "" {
		t.Fatal("WriteSignature returned an empty entry")
	}
}
