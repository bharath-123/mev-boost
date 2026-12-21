package gloas

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	builderApiGloas "github.com/attestantio/go-builder-client/api/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/flashbots/go-boost-utils/bls"
	"github.com/stretchr/testify/require"
)

// Commit-Boost v0.12.1-rc1 delegated_auth::shared_vector, also used by Helix.
func TestDelegatedHoodiVector(t *testing.T) {
	const fixtures = "../../../testdata/delegated_auth/"
	proposerJSON, err := os.ReadFile(fixtures + "proposer-auth.json")
	require.NoError(t, err)
	relayJSON, err := os.ReadFile(fixtures + "relay-auth.json")
	require.NoError(t, err)
	relaySSZ, err := os.ReadFile(fixtures + "relay-auth.ssz")
	require.NoError(t, err)

	domain := testDomain(phase0.Version{0x10, 0, 9, 0x10})
	proposer, err := bls.SecretKeyFromBytes(bytes.Repeat([]byte{0x11}, 32))
	require.NoError(t, err)
	pk, err := bls.PublicKeyFromSecretKey(proposer)
	require.NoError(t, err)
	key, err := NewDelegateKey(bytes.Repeat([]byte{0x22}, 32))
	require.NoError(t, err)
	pub := key.PublicKey()
	msg := &builderApiGloas.BuilderRequestAuth{Slot: 1234567, Data: pub[:]}
	auth := &builderApiGloas.SignedBuilderRequestAuth{Message: msg, Signature: testSign(t, msg, proposer, domain)}
	encoded, err := json.Marshal(auth)
	require.NoError(t, err)
	require.JSONEq(t, string(proposerJSON), string(encoded))

	d, err := key.Authorize(auth, pk.Bytes(), domain)
	require.NoError(t, err)
	signed, err := d.Sign("relay.example.com")
	require.NoError(t, err)
	encoded, err = json.Marshal(signed)
	require.NoError(t, err)
	require.JSONEq(t, string(relayJSON), string(encoded))
	encoded, err = signed.MarshalSSZ()
	require.NoError(t, err)
	require.Equal(t, relaySSZ, encoded)

	prefix := string([]byte{0xff, 0, 'A'})
	other, err := d.Sign(prefix)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(other.Message.Data, []byte(prefix+"?delegate=")))
	require.NotEqual(t, signed.Signature, other.Signature)
	limit := MaxBuilderAuthDataSize - len(other.Message.Data) + len(prefix)
	_, err = d.Sign(strings.Repeat("x", limit))
	require.NoError(t, err)
	_, err = d.Sign(strings.Repeat("x", limit+1))
	require.ErrorIs(t, err, ErrAuthDataTooLarge)
	for _, bad := range []string{string(pub[:]), "x?delegate=y"} {
		_, err = d.Sign(bad)
		require.ErrorIs(t, err, ErrAmbiguousRelay)
	}
	_, err = key.Authorize(auth, pub, domain)
	require.ErrorIs(t, err, ErrInvalidDelegation)
	msg.Slot++
	_, err = key.Authorize(auth, pk.Bytes(), domain)
	require.ErrorIs(t, err, ErrInvalidDelegation)
	msg.Data = append(msg.Data, '?')
	auth.Signature = testSign(t, msg, proposer, domain)
	_, err = key.Authorize(auth, pk.Bytes(), domain)
	require.ErrorIs(t, err, ErrInvalidDelegation)
	msg.Data = pub[:]
	auth.Signature = phase0.BLSSignature{0xc0}
	_, err = key.Authorize(auth, phase0.BLSPubKey{0xc0}, domain)
	require.ErrorIs(t, err, ErrInvalidDelegation)
}
