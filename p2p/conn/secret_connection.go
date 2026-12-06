package conn

import (
	"bytes"
	"crypto/cipher"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"time"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cometbft/cometbft/crypto"
	cryptoenc "github.com/cometbft/cometbft/crypto/encoding"
	"github.com/cometbft/cometbft/libs/async"
	"github.com/cometbft/cometbft/libs/protoio"
	cmtsync "github.com/cometbft/cometbft/libs/sync"
	tmp2p "github.com/cometbft/cometbft/proto/tendermint/p2p"

	gogotypes "github.com/cosmos/gogoproto/types"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	dataLenSize      = 4
	dataMaxSize      = 1024
	totalFrameSize   = dataMaxSize + dataMaxSize
	aeadSizeOverhead = 16
	aeadKeySize      = chacha20poly1305.KeySize
	aeadNonceSize    = chacha20poly1305.NonceSize

	mlkemSeedSize   = mlkem768.KeySeedSize
	mlkemPubKeySize = mlkem768.PublicKeySize
	mlkemCTSize     = mlkem768.CiphertextSize
	mlkemSSSize     = 32

	transcriptLabel = "TESSERAK_SECRET_CONNECTION_TRANSCRIPT"
)

var (
	secretConnKeyAndChallengeGen = []byte("TESSERAK_SECRET_CONNECTION_KEY_AND_CHALLENGE_GEN")
)

type SecretConnection struct {
	recvAead cipher.AEAD
	sendAead cipher.AEAD

	remPubKey crypto.PubKey
	conn      io.ReadWriteCloser

	recvMtx         cmtsync.Mutex
	recvBuffer      []byte
	recvNonce       *[aeadNonceSize]byte
	recvFrame       []byte
	recvSealedFrame []byte

	sendMtx         cmtsync.Mutex
	sendNonce       *[aeadNonceSize]byte
	sendFrame       []byte
	sendSealedFrame []byte
}

func MakeSecretConnection(conn io.ReadWriteCloser, locPrivKey crypto.PrivKey) (*SecretConnection, error) {
	locPubKey := locPrivKey.PubKey()

	locEphSeed := make([]byte, mlkemSeedSize)
	if _, err := io.ReadFull(crand.Reader, locEphSeed); err != nil {
		return nil, fmt.Errorf("could not generate ephemeral seed: %w", err)
	}
	locEphPub, locEphPriv := mlkem768.NewKeyFromSeed(locEphSeed)

	remEphPub, err := shareEphPubKey(conn, locEphPub)
	if err != nil {
		return nil, err
	}

	locPubBytes, _ := locEphPub.MarshalBinary()
	remPubBytes, _ := remEphPub.MarshalBinary()
	loEphPub, hiEphPub := sortBytes(locPubBytes, remPubBytes)
	locIsLeast := bytes.Equal(locPubBytes, loEphPub)

	locCT := make([]byte, mlkemCTSize)
	locSS := make([]byte, mlkemSSSize)
	remEphPub.EncapsulateTo(locCT, locSS, nil)

	remCT, err := shareCiphertext(conn, locCT)
	if err != nil {
		return nil, fmt.Errorf("ciphertext exchange failed: %w", err)
	}

	remSS := make([]byte, mlkemSSSize)
	locEphPriv.DecapsulateTo(remSS, remCT)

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

	recvSecret, sendSecret := deriveSecrets(dhSecret, locIsLeast)

	sendAead, err := chacha20poly1305.New(sendSecret[:])
	if err != nil {
		return nil, errors.New("invalid send SecretConnection Key")
	}
	recvAead, err := chacha20poly1305.New(recvSecret[:])
	if err != nil {
		return nil, errors.New("invalid receive SecretConnection Key")
	}

	sc := &SecretConnection{
		conn:            conn,
		recvBuffer:      nil,
		recvNonce:       new([aeadNonceSize]byte),
		sendNonce:       new([aeadNonceSize]byte),
		recvAead:        recvAead,
		sendAead:        sendAead,
		recvFrame:       make([]byte, totalFrameSize),
		recvSealedFrame: make([]byte, aeadSizeOverhead+totalFrameSize),
		sendFrame:       make([]byte, totalFrameSize),
		sendSealedFrame: make([]byte, aeadSizeOverhead+totalFrameSize),
	}

	locSignature, err := signChallenge(&challenge, locPrivKey)
	if err != nil {
		return nil, err
	}

	authSigMsg, err := shareAuthSignature(sc, locPubKey, locSignature)
	if err != nil {
		return nil, err
	}

	remPubKey, remSignature := authSigMsg.Key, authSigMsg.Sig
	if !remPubKey.VerifySignature(challenge[:], remSignature) {
		return nil, errors.New("challenge verification failed")
	}

	sc.remPubKey = remPubKey
	return sc, nil
}

func (sc *SecretConnection) RemotePubKey() crypto.PubKey {
	return sc.remPubKey
}

func (sc *SecretConnection) Write(data []byte) (n int, err error) {
	sc.sendMtx.Lock()
	defer sc.sendMtx.Unlock()
	sealedFrame, frame := sc.sendSealedFrame, sc.sendFrame

	for 0 < len(data) {
		if err := func() error {
			var chunk []byte
			if dataMaxSize < len(data) {
				chunk = data[:dataMaxSize]
				data = data[dataMaxSize:]
			} else {
				chunk = data
				data = nil
			}
			chunkLength := len(chunk)
			binary.LittleEndian.PutUint32(frame, uint32(chunkLength))
			copy(frame[dataLenSize:], chunk)

			sc.sendAead.Seal(sealedFrame[:0], sc.sendNonce[:], frame, nil)
			incrNonce(sc.sendNonce)

			_, err = sc.conn.Write(sealedFrame)
			if err != nil {
				return err
			}
			n += len(chunk)
			return nil
		}(); err != nil {
			return n, err
		}
	}
	return n, err
}

func (sc *SecretConnection) Read(data []byte) (n int, err error) {
	sc.recvMtx.Lock()
	defer sc.recvMtx.Unlock()

	if 0 < len(sc.recvBuffer) {
		n = copy(data, sc.recvBuffer)
		sc.recvBuffer = sc.recvBuffer[n:]
		return n, err
	}

	sealedFrame := sc.recvSealedFrame
	_, err = io.ReadFull(sc.conn, sealedFrame)
	if err != nil {
		return n, err
	}

	frame := sc.recvFrame
	_, err = sc.recvAead.Open(frame[:0], sc.recvNonce[:], sealedFrame, nil)
	if err != nil {
		return n, fmt.Errorf("failed to decrypt SecretConnection: %w", err)
	}
	incrNonce(sc.recvNonce)

	var chunkLength = binary.LittleEndian.Uint32(frame)
	if chunkLength > dataMaxSize {
		return 0, errors.New("chunkLength is greater than dataMaxSize")
	}
	var chunk = frame[dataLenSize : dataLenSize+chunkLength]
	n = copy(data, chunk)
	if n < len(chunk) {
		sc.recvBuffer = make([]byte, len(chunk)-n)
		copy(sc.recvBuffer, chunk[n:])
	}
	return n, err
}

func (sc *SecretConnection) Close() error                  { return sc.conn.Close() }
func (sc *SecretConnection) LocalAddr() net.Addr           { return sc.conn.(net.Conn).LocalAddr() }
func (sc *SecretConnection) RemoteAddr() net.Addr          { return sc.conn.(net.Conn).RemoteAddr() }
func (sc *SecretConnection) SetDeadline(t time.Time) error { return sc.conn.(net.Conn).SetDeadline(t) }
func (sc *SecretConnection) SetReadDeadline(t time.Time) error {
	return sc.conn.(net.Conn).SetReadDeadline(t)
}
func (sc *SecretConnection) SetWriteDeadline(t time.Time) error {
	return sc.conn.(net.Conn).SetWriteDeadline(t)
}

func shareEphPubKey(conn io.ReadWriter, locEphPub *mlkem768.PublicKey) (*mlkem768.PublicKey, error) {
	locPubBytes, err := locEphPub.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal local pubkey: %w", err)
	}

	var trs, _ = async.Parallel(
		func(_ int) (val interface{}, abort bool, err error) {
			_, err = protoio.NewDelimitedWriter(conn).WriteMsg(&gogotypes.BytesValue{Value: locPubBytes})
			if err != nil {
				return nil, true, err
			}
			return nil, false, nil
		},
		func(_ int) (val interface{}, abort bool, err error) {
			var bytesVal gogotypes.BytesValue
			_, err = protoio.NewDelimitedReader(conn, 4*1024*1024).ReadMsg(&bytesVal)
			if err != nil {
				return nil, true, err
			}
			var remPub mlkem768.PublicKey
			err = remPub.Unpack(bytesVal.Value)
			if err != nil {
				return nil, true, err
			}
			return &remPub, false, nil
		},
	)

	if trs.FirstError() != nil {
		return nil, trs.FirstError()
	}

	return trs.FirstValue().(*mlkem768.PublicKey), nil
}

func shareCiphertext(conn io.ReadWriter, locCT []byte) ([]byte, error) {
	var trs, _ = async.Parallel(
		func(_ int) (val interface{}, abort bool, err error) {
			_, err = protoio.NewDelimitedWriter(conn).WriteMsg(&gogotypes.BytesValue{Value: locCT})
			if err != nil {
				return nil, true, err
			}
			return nil, false, nil
		},
		func(_ int) (val interface{}, abort bool, err error) {
			var bytesVal gogotypes.BytesValue
			_, err = protoio.NewDelimitedReader(conn, 4*1024*1024).ReadMsg(&bytesVal)
			if err != nil {
				return nil, true, err
			}
			if len(bytesVal.Value) != mlkemCTSize {
				return nil, true, fmt.Errorf("unexpected ciphertext size: got %d, expected %d",
					len(bytesVal.Value), mlkemCTSize)
			}
			return bytesVal.Value, false, nil
		},
	)

	if trs.FirstError() != nil {
		return nil, trs.FirstError()
	}

	return trs.FirstValue().([]byte), nil
}

func computeTranscriptChallenge(loEphPub, hiEphPub, dhSecret []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(transcriptLabel))
	var loLen [4]byte
	binary.BigEndian.PutUint32(loLen[:], uint32(len(loEphPub)))
	h.Write(loLen[:])
	h.Write(loEphPub)
	var hiLen [4]byte
	binary.BigEndian.PutUint32(hiLen[:], uint32(len(hiEphPub)))
	h.Write(hiLen[:])
	h.Write(hiEphPub)
	h.Write(dhSecret)
	var challenge [32]byte
	copy(challenge[:], h.Sum(nil))
	return challenge
}

func sortBytes(a, b []byte) (lo, hi []byte) {
	if bytes.Compare(a, b) < 0 {
		return a, b
	}
	return b, a
}

func deriveSecrets(dhSecret []byte, locIsLeast bool) (recvSecret, sendSecret *[aeadKeySize]byte) {
	hash := sha256.New
	hkdf := hkdf.New(hash, dhSecret, nil, secretConnKeyAndChallengeGen)
	res := new([2*aeadKeySize + 32]byte)
	_, err := io.ReadFull(hkdf, res[:])
	if err != nil {
		panic(err)
	}

	recvSecret = new([aeadKeySize]byte)
	sendSecret = new([aeadKeySize]byte)

	if locIsLeast {
		copy(recvSecret[:], res[0:aeadKeySize])
		copy(sendSecret[:], res[aeadKeySize:aeadKeySize*2])
	} else {
		copy(sendSecret[:], res[0:aeadKeySize])
		copy(recvSecret[:], res[aeadKeySize:aeadKeySize*2])
	}

	return
}

func signChallenge(challenge *[32]byte, locPrivKey crypto.PrivKey) ([]byte, error) {
	signature, err := locPrivKey.Sign(challenge[:])
	if err != nil {
		return nil, err
	}
	return signature, nil
}

type authSigMessage struct {
	Key crypto.PubKey
	Sig []byte
}

func shareAuthSignature(sc io.ReadWriter, pubKey crypto.PubKey, signature []byte) (recvMsg authSigMessage, err error) {
	var trs, _ = async.Parallel(
		func(_ int) (val interface{}, abort bool, err error) {
			pbpk, err := cryptoenc.PubKeyToProto(pubKey)
			if err != nil {
				return nil, true, err
			}
			_, err = protoio.NewDelimitedWriter(sc).WriteMsg(&tmp2p.AuthSigMessage{PubKey: pbpk, Sig: signature})
			if err != nil {
				return nil, true, err
			}
			return nil, false, nil
		},
		func(_ int) (val interface{}, abort bool, err error) {
			var pba tmp2p.AuthSigMessage
			_, err = protoio.NewDelimitedReader(sc, 1024*1024).ReadMsg(&pba)
			if err != nil {
				return nil, true, err
			}

			pk, err := cryptoenc.PubKeyFromProto(pba.PubKey)
			if err != nil {
				return nil, true, err
			}

			_recvMsg := authSigMessage{
				Key: pk,
				Sig: pba.Sig,
			}
			return _recvMsg, false, nil
		},
	)

	if trs.FirstError() != nil {
		err = trs.FirstError()
		return recvMsg, err
	}

	var _recvMsg = trs.FirstValue().(authSigMessage)
	return _recvMsg, nil
}

func incrNonce(nonce *[aeadNonceSize]byte) {
	counter := binary.LittleEndian.Uint64(nonce[4:])
	if counter == math.MaxUint64 {
		panic("can't increase nonce without overflow")
	}
	counter++
	binary.LittleEndian.PutUint64(nonce[4:], counter)
}
