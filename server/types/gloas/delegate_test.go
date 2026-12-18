package gloas

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	builderApiGloas "github.com/attestantio/go-builder-client/api/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/flashbots/go-boost-utils/bls"
	"github.com/stretchr/testify/require"
)

// Commit-Boost v0.12.1-rc1 delegated_auth::shared_vector, also used by Helix.
func TestDelegatedHoodiVector(t *testing.T) {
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
	require.Equal(t, "0xa1866014d14eadbaacbf0644ae71b6563a17226edd2932874ea36e8883b32973c49e377d40534949bd56c08a8877d53604e5aa0682bba00c64297a03de0616be7b798989c57e52d822b05167aee15ab53a4070a5a732367a596ce7409759d6fa", auth.Signature.String())
	d, err := key.Authorize(auth, pk.Bytes(), domain)
	require.NoError(t, err)
	signed, err := d.Sign("relay.example.com")
	require.NoError(t, err)
	encoded, err := signed.MarshalSSZ()
	require.NoError(t, err)
	require.Equal(t, sharedDelegatedSSZ, hex.EncodeToString(encoded))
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

const sharedDelegatedSSZ = "640000008ea4199facf03095fd750a7979d20e48e51c42d217c89b4a2e452b49303856d62cfa7d1561fbb752551ac3d782d34a510edefab27725f2c2d08679a2f4def459eb5e0e14046c92e55347497166cb05af987138d57ed372ea5b4393345cece9160c00000087d612000000000072656c61792e6578616d706c652e636f6d3f64656c65676174653d3078386235363032636535396662313133656563366136643931373930396234356531303536306536396134636161333834643930303661623466613136313663343838336638396234633733316663633933326661633162336238626638326436267369676e61747572653d3078613138363630313464313465616462616163626630363434616537316236353633613137323236656464323933323837346561333665383838336233323937336334396533373764343035333439343962643536633038613838373764353336303465356161303638326262613030633634323937613033646530363136626537623739383938396335376535326438323262303531363761656531356162353361343037306135613733323336376135393663653734303937353964366661"
