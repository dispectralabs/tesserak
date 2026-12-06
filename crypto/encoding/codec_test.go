package encoding

import (
	"testing"

	"github.com/cometbft/cometbft/crypto/dilithium3"
	pc "github.com/cometbft/cometbft/proto/tendermint/crypto"
)

func TestDilithium3PubKeyToProto(t *testing.T) {
	privKey := dilithium3.GenPrivKey()
	pubKey := privKey.PubKey()

	protoKey, err := PubKeyToProto(pubKey)
	if err != nil {
		t.Fatalf("PubKeyToProto failed: %v", err)
	}

	dilKey, ok := protoKey.Sum.(*pc.PublicKey_Dilithium3)
	if !ok {
		t.Fatal("expected PublicKey_Dilithium3 type in proto")
	}
	if len(dilKey.Dilithium3) != dilithium3.PubKeySize {
		t.Fatalf("expected proto key size %d, got %d", dilithium3.PubKeySize, len(dilKey.Dilithium3))
	}
}

func TestDilithium3PubKeyFromProto(t *testing.T) {
	privKey := dilithium3.GenPrivKey()
	pubKey := privKey.PubKey()

	protoKey, err := PubKeyToProto(pubKey)
	if err != nil {
		t.Fatalf("PubKeyToProto failed: %v", err)
	}

	recoveredKey, err := PubKeyFromProto(protoKey)
	if err != nil {
		t.Fatalf("PubKeyFromProto failed: %v", err)
	}

	if !pubKey.Equals(recoveredKey) {
		t.Fatal("recovered key does not match original")
	}
}

func TestDilithium3RoundTrip(t *testing.T) {
	privKey := dilithium3.GenPrivKey()
	pubKey := privKey.PubKey()
	msg := []byte("tesserak proto round trip test")

	sig, err := privKey.Sign(msg)
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}

	protoKey, err := PubKeyToProto(pubKey)
	if err != nil {
		t.Fatalf("PubKeyToProto failed: %v", err)
	}

	recoveredKey, err := PubKeyFromProto(protoKey)
	if err != nil {
		t.Fatalf("PubKeyFromProto failed: %v", err)
	}

	if !recoveredKey.VerifySignature(msg, sig) {
		t.Fatal("signature verification failed after proto round trip")
	}
}
