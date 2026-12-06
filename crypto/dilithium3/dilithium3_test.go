package dilithium3

import (
	"testing"
)

func TestGenPrivKey(t *testing.T) {
	privKey := GenPrivKey()
	if len(privKey) != PrivateKeySize {
		t.Fatalf("expected privkey size %d, got %d", PrivateKeySize, len(privKey))
	}
}

func TestPrivKeyPubKey(t *testing.T) {
	privKey := GenPrivKey()
	pubKey := privKey.PubKey()
	dilPubKey, ok := pubKey.(PubKey)
	if !ok {
		t.Fatal("expected dilithium3.PubKey type")
	}
	if len(dilPubKey) != PubKeySize {
		t.Fatalf("expected pubkey size %d, got %d", PubKeySize, len(dilPubKey))
	}
}

func TestPubKeyAddress(t *testing.T) {
	privKey := GenPrivKey()
	pubKey := privKey.PubKey()
	addr := pubKey.Address()
	if len(addr) == 0 {
		t.Fatal("address should not be empty")
	}
}

func TestSignVerify(t *testing.T) {
	privKey := GenPrivKey()
	pubKey := privKey.PubKey()
	msg := []byte("tesserak post-quantum test message")

	sig, err := privKey.Sign(msg)
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}
	if len(sig) != SignatureSize {
		t.Fatalf("expected signature size %d, got %d", SignatureSize, len(sig))
	}

	if !pubKey.VerifySignature(msg, sig) {
		t.Fatal("signature verification failed")
	}
}

func TestSignVerifyWrongMessage(t *testing.T) {
	privKey := GenPrivKey()
	pubKey := privKey.PubKey()

	sig, err := privKey.Sign([]byte("correct message"))
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}

	if pubKey.VerifySignature([]byte("wrong message"), sig) {
		t.Fatal("verification should fail with wrong message")
	}
}

func TestSignVerifyWrongSignatureSize(t *testing.T) {
	privKey := GenPrivKey()
	pubKey := privKey.PubKey()

	if pubKey.VerifySignature([]byte("test"), []byte("short")) {
		t.Fatal("verification should fail with wrong signature size")
	}
}

func TestPrivKeyEquals(t *testing.T) {
	privKey1 := GenPrivKey()
	privKey2 := GenPrivKey()

	if privKey1.Equals(privKey2) {
		t.Fatal("different keys should not be equal")
	}
	if !privKey1.Equals(privKey1) {
		t.Fatal("same key should equal itself")
	}
}

func TestPubKeyEquals(t *testing.T) {
	privKey := GenPrivKey()
	pubKey1 := privKey.PubKey()
	pubKey2 := GenPrivKey().PubKey()

	if !pubKey1.Equals(pubKey1) {
		t.Fatal("same pubkey should equal itself")
	}
	if pubKey1.Equals(pubKey2) {
		t.Fatal("different pubkeys should not be equal")
	}
}

func TestPrivKeyType(t *testing.T) {
	privKey := GenPrivKey()
	if privKey.Type() != KeyType {
		t.Fatalf("expected key type %s, got %s", KeyType, privKey.Type())
	}
}

func TestPubKeyType(t *testing.T) {
	pubKey := GenPrivKey().PubKey()
	if pubKey.Type() != KeyType {
		t.Fatalf("expected key type %s, got %s", KeyType, pubKey.Type())
	}
}

func TestGenPrivKeyFromSecret(t *testing.T) {
	secret := []byte("tesserak secret seed")
	privKey1 := GenPrivKeyFromSecret(secret)
	privKey2 := GenPrivKeyFromSecret(secret)

	if !privKey1.Equals(privKey2) {
		t.Fatal("same secret should produce same key")
	}

	pubKey1 := privKey1.PubKey()
	pubKey2 := privKey2.PubKey()
	if !pubKey1.Equals(pubKey2) {
		t.Fatal("same secret should produce same pubkey")
	}
}

func TestPubKeyString(t *testing.T) {
	pubKey := GenPrivKey().PubKey()
	dilPubKey, ok := pubKey.(PubKey)
	if !ok {
		t.Fatal("expected dilithium3.PubKey type")
	}
	s := dilPubKey.String()
	if len(s) == 0 {
		t.Fatal("pubkey string should not be empty")
	}
}
