package gloas

import (
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/flashbots/go-boost-utils/bls"
)

// DelegateKey is immutable so outstanding requests can finish during rotation.
type DelegateKey struct {
	secret bls.SecretKey
	public phase0.BLSPubKey
}

func NewDelegateKey(raw []byte) (*DelegateKey, error) {
	var key DelegateKey
	if err := key.secret.SetBytesCanonical(raw); err != nil {
		return nil, err
	}
	pk, err := bls.PublicKeyFromSecretKey(&key.secret)
	if err != nil {
		return nil, err
	}
	key.public = pk.Bytes()
	return &key, nil
}

func (k *DelegateKey) PublicKey() phase0.BLSPubKey { return k.public }
