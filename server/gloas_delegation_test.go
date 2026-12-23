package server

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"testing"
	"time"

	builderApiGloas "github.com/attestantio/go-builder-client/api/gloas"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/flashbots/go-boost-utils/bls"
	"github.com/flashbots/mev-boost/config"
	"github.com/flashbots/mev-boost/server/types"
	gloasAPI "github.com/flashbots/mev-boost/server/types/gloas"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

func newDelegate(t *testing.T) *gloasAPI.DelegateKey {
	t.Helper()
	key, err := gloasAPI.NewDelegateKey(bls.SecretKeyToBytes(newTestProposer(t).sk))
	require.NoError(t, err)
	return key
}

func TestDelegatedAuction(t *testing.T) {
	for _, encoding := range []string{MediaTypeJSON, MediaTypeOctetStream} {
		t.Run(encoding, func(t *testing.T) {
			be := newTestBackend(t, 3, time.Second)
			logger, logs := logtest.NewNullLogger()
			be.boost.log = logrus.NewEntry(logger)
			setDistinctAuthData(be)
			proposer := newTestProposer(t)
			key := newDelegate(t)
			pub := key.PublicKey()
			auth := proposer.signAuth(t, pub[:], 1)
			relays := be.boost.relayConfigs
			mux := config.MuxMap{proposer.pubkey: {RelayConfigs: relays[1:], LateInSlotTimeMs: 2500}}
			require.NoError(t, be.boost.UpdateConfig(relays[:1], 950, 2000, mux, key))
			path := bidPath(1, proposer.pubkey)
			prefPath := "/eth/v1/builder/builder_preferences/" + proposer.pubkey
			prefs := &builderApiGloas.BuilderPreferencesRequest{Auth: auth, Preferences: &builderApiGloas.BuilderPreferences{MaxExecutionPayment: 20}}
			prefBody := mustJSON(t, prefs)
			bidBody := mustJSON(t, auth)
			if encoding == MediaTypeOctetStream {
				var err error
				prefBody, err = prefs.MarshalSSZ()
				require.NoError(t, err)
				bidBody, err = auth.MarshalSSZ()
				require.NoError(t, err)
			}
			received := make([][]byte, 3)
			bids := make([][]byte, 3)
			for i, relay := range be.relays {
				relay.OverrideHandleSubmitBuilderPreferences(func(w http.ResponseWriter, r *http.Request) {
					received[i], _ = io.ReadAll(r.Body)
					if i == 2 {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					w.WriteHeader(http.StatusAccepted)
				})
				value, payment := uint64(100), uint64(0)
				if i == 2 {
					value, payment = 60, 80
				}
				bid := relay.MakeExecutionPayloadBid(value, payment, 1, testParentHash, testParentRoot, testParentHash)
				reply := mustJSON(t, gloasAPI.ExecutionPayloadBidResponse{Version: "gloas", Data: bid})
				if encoding == MediaTypeOctetStream {
					var err error
					reply, err = bid.MarshalSSZ()
					require.NoError(t, err)
				}
				relay.OverrideHandleGetExecutionPayloadBid(func(w http.ResponseWriter, r *http.Request) {
					bids[i], _ = io.ReadAll(r.Body)
					w.Header().Set(HeaderContentType, encoding)
					_, _ = w.Write(reply)
				})
			}
			get := func() phase0.Gwei {
				t.Helper()
				rr := be.requestBytes(t, http.MethodPost, path, gloasHeader(encoding, encoding, 600), bidBody)
				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				require.Equal(t, encoding, rr.Header().Get(HeaderContentType))
				if encoding == MediaTypeOctetStream {
					var result gloas.SignedExecutionPayloadBid
					require.NoError(t, result.UnmarshalSSZ(rr.Body.Bytes()))
					return result.Message.Value
				}
				var result gloasAPI.ExecutionPayloadBidResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &result))
				return result.Data.Message.Value
			}
			require.Equal(t, phase0.Gwei(60), get(), "without a cap 60 + 80 beats 100")
			var winners []*logrus.Entry
			for _, entry := range logs.AllEntries() {
				if entry.Message == "best delegated bid" {
					winners = append(winners, entry)
				}
			}
			require.Len(t, winners, 1)
			require.Equal(t, relays[2].RelayEntry.GetURI(""), winners[0].Data["relay"])
			require.Equal(t, phase0.Gwei(140), winners[0].Data["rankingValueGwei"])
			require.Equal(t, testParentHash, winners[0].Data["blockHash"])
			rr := be.requestBytes(t, http.MethodPost, prefPath, gloasHeader(encoding, "", 600), prefBody)
			require.Equal(t, http.StatusAccepted, rr.Code, rr.Body.String())
			prefs.Preferences.MaxExecutionPayment = 90
			rr = be.request(t, http.MethodPost, prefPath, gloasHeader(MediaTypeJSON, "", 600), prefs)
			require.Equal(t, http.StatusBadRequest, rr.Code)
			require.NoError(t, be.boost.UpdateConfig(relays[:1], 950, 2000, mux, key))
			require.Equal(t, phase0.Gwei(100), get(), "after reload 60 + 20 loses to 100")
			winners = nil
			for _, entry := range logs.AllEntries() {
				if entry.Message == "best delegated bid" {
					winners = append(winners, entry)
				}
			}
			require.Len(t, winners, 2)
			require.Equal(t, relays[1].RelayEntry.GetURI(""), winners[1].Data["relay"])
			require.Equal(t, phase0.Gwei(100), winners[1].Data["rankingValueGwei"])
			require.Zero(t, be.relays[0].GetRequestCount(path))
			require.Zero(t, be.relays[0].GetRequestCount(prefPath))
			for _, i := range []int{1, 2} {
				require.Equal(t, 1, be.relays[i].GetRequestCount(prefPath))
				var got builderApiGloas.BuilderPreferencesRequest
				var bidAuth builderApiGloas.SignedBuilderRequestAuth
				if encoding == MediaTypeOctetStream {
					require.NoError(t, got.UnmarshalSSZ(received[i]))
					require.NoError(t, bidAuth.UnmarshalSSZ(bids[i]))
				} else {
					require.NoError(t, json.Unmarshal(received[i], &got))
					require.NoError(t, json.Unmarshal(bids[i], &bidAuth))
				}
				require.Equal(t, phase0.Gwei(20), got.Preferences.MaxExecutionPayment)
				require.Equal(t, got.Auth, &bidAuth)
				require.Equal(t, fmt.Sprintf("relay-%d?delegate=%s&signature=%s", i, pub, auth.Signature), string(bidAuth.Message.Data))
				ok, err := gloasAPI.Verify(&bidAuth, pub, be.boost.requestAuthDomain)
				require.NoError(t, err)
				require.True(t, ok)
			}
		})
	}
}

func TestDelegatedRouting(t *testing.T) {
	be := newTestBackend(t, 2, time.Second)
	setDistinctAuthData(be)
	relays := be.boost.relayConfigs
	key := newDelegate(t)
	pub := key.PublicKey()
	p := newTestProposer(t)
	path := bidPath(1, p.pubkey)
	request := func(auth *builderApiGloas.SignedBuilderRequestAuth) int {
		return be.request(t, http.MethodPost, path, gloasHeader(MediaTypeJSON, MediaTypeJSON, 250), auth).Code
	}
	auth := p.signAuth(t, pub[:], 1)
	require.Equal(t, 400, request(auth))
	require.NoError(t, be.boost.UpdateConfig(relays, 950, 2000, nil, key))
	require.Equal(t, 401, request(newTestProposer(t).signAuth(t, pub[:], 1)))
	require.Equal(t, 400, request(p.signAuth(t, pub[:], 2)))
	bad := relays[0]
	bad.RelayEntry.AuthData = string(pub[:])
	require.ErrorIs(t, be.boost.UpdateConfig([]types.RelayConfig{bad}, 950, 2000, nil, key), gloasAPI.ErrAmbiguousRelay)
	require.Equal(t, 200, request(p.signAuth(t, []byte("relay-1"), 1)))
	require.Zero(t, be.relays[0].GetRequestCount(path))
	require.Equal(t, 1, be.relays[1].GetRequestCount(path))
	be.relays[0].OverrideHandleGetExecutionPayloadBid(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(350 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	})
	require.Equal(t, 200, request(auth), "a slow relay must not suppress a timely bid")
	require.Equal(t, 1, be.relays[0].GetRequestCount(path))
	require.NoError(t, be.boost.UpdateConfig(relays, 950, 2000, nil, newDelegate(t)))
	require.Equal(t, 400, request(auth))
}

func TestDelegatedBidFiltering(t *testing.T) {
	be := newTestBackend(t, 5, time.Second)
	setDistinctAuthData(be)
	key := newDelegate(t)
	require.NoError(t, be.boost.UpdateConfig(be.boost.relayConfigs, 950, 2000, nil, key))
	pub := key.PublicKey()
	p := newTestProposer(t)
	auth := p.signAuth(t, pub[:], 1)
	request := func() int {
		return be.request(t, http.MethodPost, bidPath(1, p.pubkey), gloasHeader(MediaTypeJSON, MediaTypeJSON, 500), auth).Code
	}
	be.relays[0].ExecutionPayloadBidResponse = be.relays[0].MakeExecutionPayloadBid(999, 0, 2, testParentHash, testParentRoot, testParentHash)
	be.relays[1].ExecutionPayloadBidResponse = be.relays[1].MakeExecutionPayloadBid(999, 0, 1, testParentRoot, testParentRoot, testParentHash)
	be.relays[2].ExecutionPayloadBidResponse = be.relays[2].MakeExecutionPayloadBid(999, 0, 1, testParentHash, testParentHash, testParentHash)
	be.relays[3].OverrideHandleGetExecutionPayloadBid(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "invalid") })
	be.relays[4].OverrideHandleGetExecutionPayloadBid(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	require.Equal(t, 204, request())
}

func TestDelegatedPreferencesWithFullCache(t *testing.T) {
	be := newTestBackend(t, 1, time.Second)
	key := newDelegate(t)
	require.NoError(t, be.boost.UpdateConfig(be.boost.relayConfigs, 950, 2000, nil, key))
	caps := &be.boost.payments
	for i := range maxPaymentCaps {
		p := proposal{proposer: phase0.BLSPubKey{byte(i), byte(i >> 8)}, slot: 3}
		require.NoError(t, caps.remember(p, 1, phase0.Gwei(i)))
	}
	before := maps.Clone(caps.entries)
	require.Len(t, before, maxPaymentCaps)

	proposer := newTestProposer(t)
	pub := key.PublicKey()
	prefs := &builderApiGloas.BuilderPreferencesRequest{
		Auth:        proposer.signAuth(t, pub[:], 2),
		Preferences: &builderApiGloas.BuilderPreferences{MaxExecutionPayment: 42},
	}
	var received builderApiGloas.BuilderPreferencesRequest
	be.relays[0].OverrideHandleSubmitBuilderPreferences(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	path := "/eth/v1/builder/builder_preferences/" + proposer.pubkey
	rr := be.request(t, http.MethodPost, path, gloasHeader(MediaTypeJSON, "", 600), prefs)
	require.Equal(t, http.StatusAccepted, rr.Code, rr.Body.String())
	require.Equal(t, 1, be.relays[0].GetRequestCount(path))
	require.Equal(t, prefs.Preferences, received.Preferences)
	require.Equal(t, prefs.Auth.Message.Slot, received.Auth.Message.Slot)
	require.Equal(t, before, caps.entries)
}

func TestPaymentCaps(t *testing.T) {
	var caps paymentCaps
	p := proposal{slot: 65}
	require.NoError(t, caps.remember(p, 1, 0))
	require.NoError(t, caps.remember(p, 1, 0))
	require.Zero(t, caps.limit(p))
	require.ErrorIs(t, caps.remember(proposal{slot: 66}, 1, 1), errPreferenceTooEarly)
	for i := 1; i < maxPaymentCaps; i++ {
		p.proposer = phase0.BLSPubKey{byte(i), byte(i >> 8)}
		require.NoError(t, caps.remember(p, 1, 1))
	}
	next := proposal{slot: 66}
	require.ErrorIs(t, caps.remember(next, 2, 5), errCapsFull)
	require.NoError(t, caps.remember(next, 66, 5))
	require.Equal(t, phase0.Gwei(math.MaxUint64), caps.limit(p))
	require.Equal(t, phase0.Gwei(5), caps.limit(next))
}
