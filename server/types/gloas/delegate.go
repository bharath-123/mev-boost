package gloas

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	builderApiGloas "github.com/attestantio/go-builder-client/api/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/flashbots/go-boost-utils/bls"
)

const (
	delegateMarker = "?delegate="
	suffixSize     = len(delegateMarker) + 2 + 2*bls.PublicKeyLength + len("&signature=0x") + 2*bls.SignatureLength
)

var (
	ErrInvalidDelegation = errors.New("invalid proposer delegation")
	ErrAmbiguousRelay    = errors.New("relay auth data conflicts with delegation")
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

// Delegation binds one verified proposer authorization to its slot and domain.
type Delegation struct {
	key       *DelegateKey
	slot      phase0.Slot
	signature phase0.BLSSignature
	domain    phase0.Domain
}

func (k *DelegateKey) Authorize(auth *builderApiGloas.SignedBuilderRequestAuth, proposer phase0.BLSPubKey, domain phase0.Domain) (*Delegation, error) {
	if auth == nil || auth.Message == nil || !bytes.Equal(auth.Message.Data, k.public[:]) {
		return nil, ErrInvalidDelegation
	}
	ok, err := Verify(auth, proposer, domain)
	if err != nil || !ok {
		return nil, ErrInvalidDelegation
	}
	return &Delegation{key: k, slot: auth.Message.Slot, signature: auth.Signature, domain: domain}, nil
}

func (k *DelegateKey) ValidateRelay(prefix string) error {
	switch {
	case prefix == "":
		return ErrEmptyAuthData
	case prefix == string(k.public[:]) || strings.Contains(prefix, delegateMarker):
		return ErrAmbiguousRelay
	case len(prefix) > MaxBuilderAuthDataSize-suffixSize:
		return ErrAuthDataTooLarge
	default:
		return nil
	}
}

// Sign uses the already resolved relay identity verbatim, including binary overrides.
func (d *Delegation) Sign(prefix string) (*builderApiGloas.SignedBuilderRequestAuth, error) {
	if err := d.key.ValidateRelay(prefix); err != nil {
		return nil, err
	}
	data := fmt.Appendf(nil, "%s%s0x%x&signature=0x%x", prefix, delegateMarker, d.key.public[:], d.signature[:])
	msg := &builderApiGloas.BuilderRequestAuth{Slot: d.slot, Data: data}
	root, err := signingRoot(msg, d.domain)
	if err != nil {
		return nil, err
	}
	return &builderApiGloas.SignedBuilderRequestAuth{Message: msg, Signature: bls.Sign(&d.key.secret, root[:]).Bytes()}, nil
}
