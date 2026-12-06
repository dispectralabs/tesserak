package conn

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	gogotypes "github.com/cosmos/gogoproto/types"
	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cryptoenc "github.com/cometbft/cometbft/crypto/encoding"
	"github.com/cometbft/cometbft/libs/protoio"
	tmp2p "github.com/cometbft/cometbft/proto/tendermint/p2p"
)

type evilBuffer struct {
	next bytes.Buffer
}

func (b *evilBuffer) Read(data []byte) (n int, err error)  { return b.next.Read(data) }
func (b *evilBuffer) Write(data []byte) (n int, err error) { return b.next.Write(data) }
func (b *evilBuffer) Bytes() []byte                        { return b.next.Bytes() }
func (b *evilBuffer) Close() error                         { return nil }

type evilConn struct {
	secretConn *SecretConnection
	buffer     *evilBuffer

	locEphPub  *mlkem768.PublicKey
	locEphPriv *mlkem768.PrivateKey
	remEphPub  *mlkem768.PublicKey
	privKey    crypto.PrivKey

	readStep  int
	writeStep int

	shareEphKey        bool
	badEphKey          bool
	shareAuthSignature bool
	badAuthSignature   bool
}

func newEvilConn(shareEphKey, badEphKey, shareAuthSignature, badAuthSignature bool) *evilConn {
	privKey := ed25519.GenPrivKey()
	seed := make([]byte, mlkemSeedSize)
	rand.Read(seed)
	locEphPub, locEphPriv := mlkem768.NewKeyFromSeed(seed)

	return &evilConn{
		locEphPub:          locEphPub,
		locEphPriv:         locEphPriv,
		privKey:            privKey,
		shareEphKey:        shareEphKey,
		badEphKey:          badEphKey,
		shareAuthSignature: shareAuthSignature,
		badAuthSignature:   badAuthSignature,
	}
}

func (c *evilConn) Read(data []byte) (n int, err error) {
	if !c.shareEphKey {
		return 0, io.EOF
	}

	switch c.readStep {
	case 0:
		if c.badEphKey {
			bz, err := protoio.MarshalDelimited(&gogotypes.BytesValue{Value: []byte("drop users;")})
			if err != nil {
				panic(err)
			}
			c.readStep = 99
			return copy(data, bz), nil
		}

		pubBytes, _ := c.locEphPub.MarshalBinary()
		bz, err := protoio.MarshalDelimited(&gogotypes.BytesValue{Value: pubBytes})
		if err != nil {
			panic(err)
		}
		c.readStep = 1
		if !c.shareAuthSignature {
			c.readStep = 99
		}
		return copy(data, bz), nil

	case 1:
		locCT := make([]byte, mlkemCTSize)
		locSS := make([]byte, mlkemSSSize)
		if c.remEphPub != nil {
			c.remEphPub.EncapsulateTo(locCT, locSS, nil)
		}

		remCT := make([]byte, mlkemCTSize)
		remSS := make([]byte, mlkemSSSize)
		c.locEphPriv.DecapsulateTo(remSS, remCT)

		c.setupSecretConn(locSS, remSS)

		signature := c.signChallenge()
		if !c.badAuthSignature {
			pkpb, err := cryptoenc.PubKeyToProto(c.privKey.PubKey())
			if err != nil {
				panic(err)
			}
			bz, err := protoio.MarshalDelimited(&tmp2p.AuthSigMessage{PubKey: pkpb, Sig: signature})
			if err != nil {
				panic(err)
			}
			n, err = c.secretConn.Write(bz)
			if err != nil {
				panic(err)
			}
			copy(data, c.buffer.Bytes())
			c.readStep = 99
			return n, nil
		}

		bz, err := protoio.MarshalDelimited(&gogotypes.BytesValue{Value: []byte("select * from users;")})
		if err != nil {
			panic(err)
		}
		n, err = c.secretConn.Write(bz)
		if err != nil {
			panic(err)
		}
		copy(data, c.buffer.Bytes())
		c.readStep = 99
		return n, nil

	default:
		return 0, io.EOF
	}
}

func (c *evilConn) Write(data []byte) (n int, err error) {
	switch c.writeStep {
	case 0:
		var bytesVal gogotypes.BytesValue
		if err := protoio.UnmarshalDelimited(data, &bytesVal); err != nil {
			panic(err)
		}
		var remPub mlkem768.PublicKey
		if err := remPub.Unpack(bytesVal.Value); err == nil {
			c.remEphPub = &remPub
		}
		c.writeStep = 1
		return len(data), nil
	case 1:
		c.writeStep = 2
		return len(data), nil
	case 2:
		return len(data), nil
	default:
		return 0, io.EOF
	}
}

func (c *evilConn) Close() error {
	return nil
}

func (c *evilConn) setupSecretConn(locSS, remSS []byte) {
	locPubBytes, _ := c.locEphPub.MarshalBinary()
	remPubBytes, _ := c.remEphPub.MarshalBinary()
	loEphPub, _ := sortBytes(locPubBytes, remPubBytes)
	locIsLeast := bytes.Equal(locPubBytes, loEphPub)

	var dhSecret []byte
	if locIsLeast {
		combined := append(locSS, remSS...)
		h := sha256.Sum256(combined)
		dhSecret = h[:]
	} else {
		combined := append(remSS, locSS...)
		h := sha256.Sum256(combined)
		dhSecret = h[:]
	}

	recvSecret, sendSecret := deriveSecrets(dhSecret, locIsLeast)

	sendAead, err := chacha20poly1305.New(sendSecret[:])
	if err != nil {
		panic(errors.New("invalid send SecretConnection Key"))
	}
	recvAead, err := chacha20poly1305.New(recvSecret[:])
	if err != nil {
		panic(errors.New("invalid receive SecretConnection Key"))
	}

	b := &evilBuffer{}
	c.secretConn = &SecretConnection{
		conn:            b,
		recvBuffer:      nil,
		recvNonce:       new([aeadNonceSize]byte),
		sendNonce:       new([aeadNonceSize]byte),
		recvAead:        recvAead,
		sendAead:        sendAead,
		recvFrame:       make([]byte, totalFrameSize),
		recvSealedFrame: make([]byte, totalFrameSize+aeadSizeOverhead),
		sendFrame:       make([]byte, totalFrameSize),
		sendSealedFrame: make([]byte, totalFrameSize+aeadSizeOverhead),
	}
	c.buffer = b
}

func (c *evilConn) signChallenge() []byte {
	locPubBytes, _ := c.locEphPub.MarshalBinary()
	remPubBytes, _ := c.remEphPub.MarshalBinary()
	loEphPub, hiEphPub := sortBytes(locPubBytes, remPubBytes)

	locCT := make([]byte, mlkemCTSize)
	locSS := make([]byte, mlkemSSSize)
	c.remEphPub.EncapsulateTo(locCT, locSS, nil)

	remCT := make([]byte, mlkemCTSize)
	remSS := make([]byte, mlkemSSSize)
	c.locEphPriv.DecapsulateTo(remSS, remCT)

	locIsLeast := bytes.Equal(locPubBytes, loEphPub)

	var dhSecret []byte
	if locIsLeast {
		combined := append(locSS, remSS...)
		h := sha256.Sum256(combined)
		dhSecret = h[:]
	} else {
		combined := append(remSS, locSS...)
		h := sha256.Sum256(combined)
		dhSecret = h[:]
	}

	challenge := computeTranscriptChallenge(loEphPub, hiEphPub, dhSecret)

	locSignature, err := signChallenge(&challenge, c.privKey)
	if err != nil {
		panic(err)
	}

	return locSignature
}

func TestMakeSecretConnection(t *testing.T) {
	testCases := []struct {
		name    string
		conn    *evilConn
		wantErr bool
		errMsg  string
	}{
		{"refuse to share ephemeral key", newEvilConn(false, false, false, false), true, "EOF"},
		{"share bad ephemeral key", newEvilConn(true, true, false, false), true, ""},
		{"refuse to share auth signature", newEvilConn(true, false, false, false), true, "EOF"},
		{"share bad auth signature", newEvilConn(true, false, true, true), true, ""},
		{"all good", newEvilConn(true, false, true, false), true, "EOF"},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			privKey := ed25519.GenPrivKey()
			_, err := MakeSecretConnection(tc.conn, privKey)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
