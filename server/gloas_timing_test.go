package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/flashbots/mev-boost/config"
	gloasAPI "github.com/flashbots/mev-boost/server/types/gloas"
	"github.com/stretchr/testify/require"
)

// Keep relay I/O inside the fake clock so overlapping polls can finish out of order.
type timingTransport func(*http.Request) (*http.Response, error)

func (f timingTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDelegatedTimingGames(t *testing.T) {
	type poll struct {
		atMs, timeoutMs int
		value           uint64 // zero returns 204
		delay           time.Duration
	}
	type schedule struct {
		target, frequency uint64
		polls             []poll
	}
	// A 350 ms request leaves 300 ms after the response margin. The relay
	// client's own 250 ms timeout limits the advertised budget to 200 ms.
	once := schedule{polls: []poll{{0, 200, 50, 0}}}
	for _, tc := range []struct {
		name                 string
		a, b                 schedule
		winner               uint64
		ssz, ahead, cancel   bool
		elapsedMs, timeoutMs int
	}{
		{
			name: "delayed polls beat a normal relay with SSZ",
			a:    schedule{50, 100, []poll{{50, 200, 10, 0}, {150, 150, 80, 0}}}, b: once,
			winner: 80, ssz: true,
		}, {
			name: "normal relay beats the latest bid despite a slow higher first bid",
			a:    schedule{0, 100, []poll{{0, 200, 90, 180 * time.Millisecond}, {100, 200, 40, 0}}}, b: once,
			winner: 50, ahead: true,
		}, {
			name:   "independent polling schedules retain a winning bid after no content",
			a:      schedule{0, 75, []poll{{0, 200, 10, 0}, {75, 200, 70, 0}, {150, 150, 0, 0}}},
			b:      schedule{25, 100, []poll{{25, 200, 60, 0}, {125, 175, 90, time.Second}}},
			winner: 70,
		}, {
			name:   "a timed out final poll preserves the earlier winning bid",
			a:      schedule{0, 100, []poll{{0, 200, 80, 0}, {100, 200, 90, time.Second}}},
			b:      once,
			winner: 80,
		}, {
			name: "zero frequency waits once and target at deadline sends immediately",
			a:    schedule{295, 0, []poll{{295, 5, 80, 0}}}, b: schedule{300, 0, once.polls},
			winner: 80,
		}, {
			name: "passed and unreachable targets skip the wait under the slot cutoff",
			a:    schedule{100, 100, []poll{{0, 200, 10, 0}, {100, 200, 60, 0}}}, b: schedule{1500, 0, once.polls},
			winner: 60, elapsedMs: 1000, timeoutMs: 900,
		}, {
			name: "no successful poll",
			a:    schedule{0, 100, []poll{{0, 200, 0, 0}, {100, 200, 0, 0}}},
			b:    schedule{0, 100, []poll{{0, 200, 10, time.Second}, {100, 200, 20, time.Second}}},
		}, {
			name: "cancellation stops pending targets and in-flight polls",
			a:    schedule{100, 50, nil}, b: schedule{0, 100, []poll{{0, 200, 10, time.Second}}}, cancel: true,
		}, {
			name: "expired slot prevents fan-out", elapsedMs: 1350,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			be := newTestBackend(t, 2, 250*time.Millisecond)
			setDistinctAuthData(be)
			key := newDelegate(t)
			pub := key.PublicKey()
			proposer := newTestProposer(t)
			auth := proposer.signAuth(t, pub[:], 1)
			body := mustJSON(t, auth)
			encoding := MediaTypeJSON
			if tc.ssz {
				encoding = MediaTypeOctetStream
				var err error
				body, err = auth.MarshalSSZ()
				require.NoError(t, err)
			}
			relays := be.boost.relayConfigs
			schedules := []schedule{tc.a, tc.b}
			replies := make(map[uint64][]byte)
			for i, s := range schedules {
				relays[i].EnableTimingGames = s.target != 0 || s.frequency != 0
				relays[i].TargetFirstRequestMs = s.target
				relays[i].FrequencyGetHeaderMs = s.frequency
				for _, p := range s.polls {
					bid := be.relays[i].MakeExecutionPayloadBid(p.value, 0, 1, testParentHash, testParentRoot, testParentHash)
					if tc.ssz {
						var err error
						replies[p.value], err = bid.MarshalSSZ()
						require.NoError(t, err)
					} else {
						replies[p.value] = mustJSON(t, gloasAPI.ExecutionPayloadBidResponse{Version: "gloas", Data: bid})
					}
				}
			}
			require.NoError(t, be.boost.UpdateConfig(relays, 250, 1350, nil, key))
			synctest.Test(t, func(t *testing.T) {
				t.Helper()
				be.boost.genesisTime = uint64(time.Now().Unix()) - config.SlotTimeSec
				time.Sleep(time.Duration(tc.elapsedMs) * time.Millisecond)
				start := time.Now()
				var mu sync.Mutex
				var counts [2]int
				var bodies [2][]byte
				be.boost.httpClientGetHeader.Transport = timingTransport(func(r *http.Request) (*http.Response, error) {
					defer r.Body.Close()
					i := 0
					if r.URL.Host == relays[1].RelayEntry.URL.Host {
						i = 1
					}
					data, err := io.ReadAll(r.Body)
					if err != nil {
						return nil, err
					}
					mu.Lock()
					n := counts[i]
					counts[i]++
					if n == 0 {
						bodies[i] = data
					}
					mu.Unlock()
					if n >= len(schedules[i].polls) {
						t.Errorf("unexpected poll %d for relay %d at %v", n, i, time.Since(start))
						return nil, io.ErrUnexpectedEOF
					}
					p := schedules[i].polls[n]
					if !bytes.Equal(data, bodies[i]) {
						t.Errorf("relay %d changed auth on poll %d", i, n)
					}
					if time.Since(start) != time.Duration(p.atMs)*time.Millisecond || r.Header.Get(HeaderTimeoutMs) != strconv.Itoa(p.timeoutMs) {
						t.Errorf("relay %d poll %d: sent at %v with timeout %s ms, want %d ms and %d ms", i, n, time.Since(start), r.Header.Get(HeaderTimeoutMs), p.atMs, p.timeoutMs)
					}
					select {
					case <-r.Context().Done():
						return nil, r.Context().Err()
					case <-time.After(p.delay):
					}
					w := httptest.NewRecorder()
					if p.value == 0 {
						w.WriteHeader(http.StatusNoContent)
					} else {
						w.Header().Set(HeaderContentType, encoding)
						_, _ = w.Write(replies[p.value])
					}
					return w.Result(), nil
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.cancel {
					time.AfterFunc(50*time.Millisecond, cancel)
				}
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, bidPath(1, proposer.pubkey), bytes.NewReader(body))
				req.Header = gloasHeader(encoding, encoding, max(350, tc.timeoutMs))
				if tc.ahead {
					req.Header.Set(HeaderDateMilliseconds, strconv.FormatInt(start.Add(time.Second).UnixMilli(), 10))
				}
				rr := httptest.NewRecorder()
				be.boost.getRouter().ServeHTTP(rr, req)
				if tc.cancel {
					require.Equal(t, 50*time.Millisecond, time.Since(start))
				}
				require.LessOrEqual(t, time.Since(start), 300*time.Millisecond)
				require.Equal(t, [2]int{len(tc.a.polls), len(tc.b.polls)}, counts)
				if counts[0] > 0 && counts[1] > 0 {
					require.NotEqual(t, bodies[0], bodies[1])
				}
				if tc.winner == 0 {
					require.Equal(t, http.StatusNoContent, rr.Code)
					return
				}
				require.Equal(t, http.StatusOK, rr.Code)
				require.Equal(t, encoding, rr.Header().Get(HeaderContentType))
				require.Equal(t, replies[tc.winner], rr.Body.Bytes())
			})
		})
	}
}
