package dilithium3

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/tmhash"
	cmtjson "github.com/cometbft/cometbft/libs/json"
)

var _ crypto.PrivKey = PrivKey{}

const (
	PrivKeyName    = "tendermint/PrivKeyDilithium3"
	PubKeyName     = "tendermint/PubKeyDilithium3"
	PubKeySize     = mldsa65.PublicKeySize
	PrivateKeySize = mldsa65.PrivateKeySize
	SignatureSize  = mldsa65.SignatureSize
	SeedSize       = mldsa65.SeedSize
	KeyType        = "dilithium3"
)

func init() {
	cmtjson.RegisterType(PubKey{}, PubKeyName)
	cmtjson.RegisterType(PrivKey{}, PrivKeyName)
}

type PrivKey []byte

func (privKey PrivKey) Bytes() []byte {
	return []byte(privKey)
}

func (privKey PrivKey) Sign(msg []byte) ([]byte, error) {
	sk, err := privKeyToCIRCL(privKey)
	if err != nil {
		return nil, err
	}
	sig := make([]byte, SignatureSize)
	if err := mldsa65.SignTo(sk, msg, nil, false, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (privKey PrivKey) PubKey() crypto.PubKey {
	sk, err := privKeyToCIRCL(privKey)
	if err != nil {
		panic(fmt.Sprintf("invalid dilithium3 private key: %v", err))
	}
	pub := sk.Public().(*mldsa65.PublicKey)
	return PubKey(pub.Bytes())
}

func (privKey PrivKey) Equals(other crypto.PrivKey) bool {
	if otherDil, ok := other.(PrivKey); ok {
		return subtle.ConstantTimeCompare(privKey, otherDil) == 1
	}
	return false
}

func (privKey PrivKey) Type() string {
	return KeyType
}

func GenPrivKey() PrivKey {
	return genPrivKey(crypto.CReader())
}

func genPrivKey(rand io.Reader) PrivKey {
	seed := make([]byte, SeedSize)
	_, err := io.ReadFull(rand, seed)
	if err != nil {
		panic(err)
	}
	var seedArr [SeedSize]byte
	copy(seedArr[:], seed)
	_, sk := mldsa65.NewKeyFromSeed(&seedArr)
	return PrivKey(sk.Bytes())
}

func GenPrivKeyFromSecret(secret []byte) PrivKey {
	seed := crypto.Sha256(secret)
	var seedArr [SeedSize]byte
	copy(seedArr[:], seed)
	_, sk := mldsa65.NewKeyFromSeed(&seedArr)
	return PrivKey(sk.Bytes())
}

func privKeyToCIRCL(key []byte) (*mldsa65.PrivateKey, error) {
	if len(key) != PrivateKeySize {
		return nil, fmt.Errorf("invalid dilithium3 privkey size: expected %d, got %d", PrivateKeySize, len(key))
	}
	var buf [PrivateKeySize]byte
	copy(buf[:], key)
	sk := new(mldsa65.PrivateKey)
	sk.Unpack(&buf)
	return sk, nil
}

var _ crypto.PubKey = PubKey{}

type PubKey []byte

func (pubKey PubKey) Address() crypto.Address {
	if len(pubKey) != PubKeySize {
		panic(fmt.Sprintf("pubkey is incorrect size: expected %d, got %d", PubKeySize, len(pubKey)))
	}
	return crypto.Address(tmhash.SumTruncated(pubKey))
}

func (pubKey PubKey) Bytes() []byte {
	return []byte(pubKey)
}

func (pubKey PubKey) VerifySignature(msg []byte, sig []byte) bool {
	if len(sig) != SignatureSize {
		return false
	}
	pk, err := pubKeyToCIRCL(pubKey)
	if err != nil {
		return false
	}
	return mldsa65.Verify(pk, msg, nil, sig)
}

func (pubKey PubKey) String() string {
	return fmt.Sprintf("PubKeyDilithium3{%X}", []byte(pubKey))
}

func (pubKey PubKey) Type() string {
	return KeyType
}

func (pubKey PubKey) Equals(other crypto.PubKey) bool {
	if otherDil, ok := other.(PubKey); ok {
		return bytes.Equal(pubKey, otherDil)
	}
	return false
}

func pubKeyToCIRCL(key []byte) (*mldsa65.PublicKey, error) {
	if len(key) != PubKeySize {
		return nil, fmt.Errorf("invalid dilithium3 pubkey size: expected %d, got %d", PubKeySize, len(key))
	}
	var buf [PubKeySize]byte
	copy(buf[:], key)
	pk := new(mldsa65.PublicKey)
	pk.Unpack(&buf)
	return pk, nil
}
