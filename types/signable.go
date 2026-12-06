package types

import (
	"github.com/cometbft/cometbft/crypto/dilithium3"
	cmtmath "github.com/cometbft/cometbft/libs/math"
)

var (
	MaxSignatureSize = cmtmath.MaxInt(dilithium3.SignatureSize, 64)
)

// Signable is an interface for all signable things.
// It typically removes signatures before serializing.
// SignBytes returns the bytes to be signed
// NOTE: chainIDs are part of the SignBytes but not
// necessarily the object themselves.
// NOTE: Expected to panic if there is an error marshaling.
type Signable interface {
	SignBytes(chainID string) []byte
}
