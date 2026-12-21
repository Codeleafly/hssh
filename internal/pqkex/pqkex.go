// Package pqkex implements hybrid post-quantum key exchange [SECURITY-002]
// combining X25519 (classical ECDH) and ML-KEM-768 (FIPS 203 post-quantum KEM)
// using only the Go standard library (crypto/ecdh + crypto/mlkem + crypto/sha256).
package pqkex

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
)

// Algorithm is the negotiated hybrid key-exchange identifier.
const Algorithm = "hssh-x25519-mlkem768-sha256"

// ServerHello holds the initiator's hybrid public key bundle sent in the handshake.
type PublicBundle struct {
	X25519 []byte `json:"x25519"`
	MLKEM  []byte `json:"mlkem"`
}

// Response holds the responder's ephemeral X25519 public key and ML-KEM ciphertext.
type Response struct {
	X25519     []byte `json:"x25519"`
	Ciphertext []byte `json:"ciphertext"`
}

// Initiator holds secret state for one hybrid handshake.
type Initiator struct {
	ecdhPriv  *ecdh.PrivateKey
	mlkemPriv *mlkem.DecapsulationKey768
}

func writeLP(h hash.Hash, b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write(b)
}

// combineSecrets derives a 32-byte hybrid shared secret from both classical
// and PQ secrets, binding the full handshake transcript with length-prefixed
// encoding.
func combineSecrets(xSecret, pqSecret, initX, respX, mlkemEK, ciphertext []byte) [32]byte {
	h := sha256.New()
	writeLP(h, []byte(Algorithm))
	writeLP(h, xSecret)
	writeLP(h, pqSecret)
	writeLP(h, initX)
	writeLP(h, respX)
	writeLP(h, mlkemEK)
	writeLP(h, ciphertext)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// NewInitiator generates fresh ephemeral X25519 and ML-KEM-768 keypairs.
func NewInitiator() (*Initiator, PublicBundle, error) {
	ep, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, PublicBundle{}, err
	}
	mp, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, PublicBundle{}, err
	}
	return &Initiator{
		ecdhPriv:  ep,
		mlkemPriv: mp,
	}, PublicBundle{
		X25519: ep.PublicKey().Bytes(),
		MLKEM:  mp.EncapsulationKey().Bytes(),
	}, nil
}

// Encapsulate produces the responder's hybrid response and 32-byte shared secret.
func Encapsulate(peer PublicBundle) (Response, [32]byte, error) {
	if len(peer.X25519) == 0 || len(peer.MLKEM) == 0 {
		return Response{}, [32]byte{}, errors.New("pqkex: incomplete peer public bundle")
	}
	peerX, err := ecdh.X25519().NewPublicKey(peer.X25519)
	if err != nil {
		return Response{}, [32]byte{}, err
	}
	myX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Response{}, [32]byte{}, err
	}
	xSecret, err := myX.ECDH(peerX)
	if err != nil {
		return Response{}, [32]byte{}, err
	}

	ek, err := mlkem.NewEncapsulationKey768(peer.MLKEM)
	if err != nil {
		return Response{}, [32]byte{}, err
	}
	pqSecret, ct := ek.Encapsulate()
	resp := Response{
		X25519:     myX.PublicKey().Bytes(),
		Ciphertext: ct,
	}
	return resp, combineSecrets(xSecret, pqSecret, peer.X25519, resp.X25519, peer.MLKEM, ct), nil
}

// Decapsulate completes the handshake on the initiator side.
func (i *Initiator) Decapsulate(resp Response) ([32]byte, error) {
	peerX, err := ecdh.X25519().NewPublicKey(resp.X25519)
	if err != nil {
		return [32]byte{}, err
	}
	xSecret, err := i.ecdhPriv.ECDH(peerX)
	if err != nil {
		return [32]byte{}, err
	}
	pqSecret, err := i.mlkemPriv.Decapsulate(resp.Ciphertext)
	if err != nil {
		return [32]byte{}, err
	}
	return combineSecrets(
		xSecret,
		pqSecret,
		i.ecdhPriv.PublicKey().Bytes(),
		resp.X25519,
		i.mlkemPriv.EncapsulationKey().Bytes(),
		resp.Ciphertext,
	), nil
}
