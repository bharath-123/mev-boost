package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"strings"
	"sync"

	builderApiGloas "github.com/attestantio/go-builder-client/api/gloas"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/flashbots/mev-boost/config"
	"github.com/flashbots/mev-boost/server/types"
	gloasAPI "github.com/flashbots/mev-boost/server/types/gloas"
	"github.com/sirupsen/logrus"
)

type proposal struct {
	proposer phase0.BLSPubKey
	slot     phase0.Slot
}

type gloasRoute struct {
	proposal   proposal
	relays     []types.RelayConfig
	lateMs     uint64
	delegation *gloasAPI.Delegation
}

func validateDelegateRelays(key *gloasAPI.DelegateKey, relays []types.RelayConfig, mux config.MuxMap) error {
	if key == nil {
		return nil
	}
	validate := func(set []types.RelayConfig) error {
		for _, relay := range set {
			if err := key.ValidateRelay(relay.RelayEntry.AuthData); err != nil {
				return fmt.Errorf("%s: %w", relay.RelayEntry.String(), err)
			}
		}
		return nil
	}
	if err := validate(relays); err != nil {
		return err
	}
	seen := make(map[*config.RuntimeMuxConfig]bool)
	for proposer, entry := range mux {
		if proposer != strings.ToLower(proposer) {
			return errDelegateMuxKey
		}
		if !seen[entry] {
			if err := validate(entry.RelayConfigs); err != nil {
				return err
			}
			seen[entry] = true
		}
	}
	return nil
}

// Sign once per relay, even when timing games send the same body repeatedly.
func (r gloasRoute) forward(log *logrus.Entry, contentType string, prefs *builderApiGloas.BuilderPreferences, send func(types.RelayConfig, []byte) *relayResponse) []*relayResponse {
	results := make([]*relayResponse, len(r.relays))
	var wg sync.WaitGroup
	for i, relay := range r.relays {
		wg.Go(func() {
			body, err := r.delegatedBody(relay.RelayEntry.AuthData, contentType, prefs)
			if err != nil {
				log.WithError(err).WithField("relay", relay.RelayEntry.String()).Warn("cannot encode delegated request")
				return
			}
			results[i] = send(relay, body)
		})
	}
	wg.Wait()
	return results
}

func (r gloasRoute) delegatedBody(prefix, contentType string, prefs *builderApiGloas.BuilderPreferences) ([]byte, error) {
	auth, err := r.delegation.Sign(prefix)
	if err != nil {
		return nil, err
	}
	var payload interface{ MarshalSSZ() ([]byte, error) } = auth
	if prefs != nil {
		payload = &builderApiGloas.BuilderPreferencesRequest{Auth: auth, Preferences: prefs}
	}
	if contentType == MediaTypeOctetStream {
		return payload.MarshalSSZ()
	}
	return json.Marshal(payload)
}

func (r gloasRoute) validateBid(log *logrus.Entry, relay types.RelayEntry, resp *relayResponse, parentHash, parentRoot string) *gloas.ExecutionPayloadBid {
	if resp == nil || resp.status != http.StatusOK {
		return nil
	}
	if resp.consensusVersion != "" && resp.consensusVersion != EthConsensusVersionGloas {
		return nil
	}

	bid := logExecutionPayloadBid(log, relay, resp)
	if bid == nil || bid.Slot != r.proposal.slot {
		return nil
	}
	if !strings.EqualFold(bid.ParentBlockHash.String(), parentHash) ||
		!strings.EqualFold(bid.ParentBlockRoot.String(), parentRoot) {
		return nil
	}
	return bid
}

// Return the winning response intact. The beacon node checks consensus validity.
func (r gloasRoute) bestBid(log *logrus.Entry, responses []*relayResponse, hash, root string, limit phase0.Gwei) *relayResponse {
	var best *relayResponse
	var highest phase0.Gwei
	for i, resp := range responses {
		bid := r.validateBid(log, r.relays[i].RelayEntry, resp, hash, root)
		if bid == nil {
			continue
		}
		value := bid.Value + min(bid.ExecutionPayment, limit, math.MaxUint64-bid.Value)
		if best == nil || value > highest {
			best, highest = resp, value
		}
	}
	return best
}

const (
	maxPreferenceLookahead = 2 * 32 // two epochs
	maxPaymentCaps         = 1024
)

var (
	errDelegateMuxKey     = errors.New("delegation requires lowercase mux validator public keys")
	errPreferenceTooEarly = errors.New("preferences more than two epochs ahead")
	errCapConflict        = errors.New("different execution payment already received for proposal")
	errCapsFull           = errors.New("too many pending proposer preferences")
)

// Caps belong to proposals, not relay configurations. Keep them across reloads.
type paymentCaps struct {
	mu      sync.Mutex
	entries map[proposal]phase0.Gwei
}

func (c *paymentCaps) remember(p proposal, current phase0.Slot, limit phase0.Gwei) error {
	if p.slot > current+maxPreferenceLookahead {
		return errPreferenceTooEarly
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// The proposer signature doesn't cover the payment. Permit retries but never
	// allow a replay to change the first cap, even if all relays timed out.
	if first, ok := c.entries[p]; ok {
		if first != limit {
			return errCapConflict
		}
		return nil
	}
	if c.entries == nil {
		c.entries = make(map[proposal]phase0.Gwei)
	}
	maps.DeleteFunc(c.entries, func(k proposal, _ phase0.Gwei) bool { return k.slot < current })
	if len(c.entries) >= maxPaymentCaps {
		return errCapsFull
	}
	c.entries[p] = limit
	return nil
}

func (c *paymentCaps) limit(p proposal) phase0.Gwei {
	c.mu.Lock()
	defer c.mu.Unlock()
	if limit, ok := c.entries[p]; ok {
		return limit
	}
	// Without a cached preference, count the full execution payment.
	return math.MaxUint64
}
