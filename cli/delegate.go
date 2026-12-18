package cli

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/flashbots/mev-boost/server/types/gloas"
	keystorev4 "github.com/wealdtech/go-eth2-wallet-encryptor-keystorev4"
)

type DelegateKeyYAML struct {
	Pubkey   string `yaml:"pubkey"`
	Keystore string `yaml:"keystore"`
	Password string `yaml:"password"`
}

var (
	errDelegateConfig = errors.New("delegate_key requires a 0x-prefixed 48-byte pubkey, keystore path and password file path")
	errKeystore       = errors.New("invalid EIP-2335 delegate keystore")
	errDecrypt        = errors.New("cannot decrypt delegate keystore")
	errKeyMismatch    = errors.New("delegate public key does not match keystore or configured pubkey")
)

func (cfg *DelegateKeyYAML) load() (*gloas.DelegateKey, error) {
	pin, err := hex.DecodeString(strings.TrimPrefix(cfg.Pubkey, "0x"))
	if err != nil || len(pin) != 48 || !strings.HasPrefix(cfg.Pubkey, "0x") || cfg.Keystore == "" || cfg.Password == "" {
		return nil, errDelegateConfig
	}
	data, err := os.ReadFile(cfg.Keystore)
	if err != nil {
		return nil, err
	}
	var store struct {
		Version int            `json:"version"`
		Pubkey  string         `json:"pubkey"`
		Crypto  map[string]any `json:"crypto"`
	}
	if json.Unmarshal(data, &store) != nil || store.Version != 4 || !validCrypto(store.Crypto) {
		return nil, errKeystore
	}
	if !strings.EqualFold(store.Pubkey, cfg.Pubkey[2:]) {
		return nil, errKeyMismatch
	}
	password, err := os.ReadFile(cfg.Password)
	if err != nil {
		return nil, err
	}
	defer clear(password)
	raw, err := keystorev4.New().Decrypt(store.Crypto, strings.TrimRight(string(password), "\r\n"))
	if err != nil {
		return nil, errDecrypt
	}
	defer clear(raw)
	key, err := gloas.NewDelegateKey(raw)
	if err != nil {
		return nil, errKeystore
	}
	if key.PublicKey() != [48]byte(pin) {
		return nil, errKeyMismatch
	}
	return key, nil
}

// The decryptor allows a missing KDF and passes the IV straight to cipher.NewCTR.
// Reject malformed parameters before decryption, including on hot reload.
func validCrypto(crypto map[string]any) bool {
	cipher, _ := crypto["cipher"].(map[string]any)
	params, _ := cipher["params"].(map[string]any)
	iv, _ := params["iv"].(string)
	checksum, _ := crypto["checksum"].(map[string]any)
	kdf, _ := crypto["kdf"].(map[string]any)
	p, _ := kdf["params"].(map[string]any)
	if len(iv) != 32 || checksum["function"] != "sha256" || p["dklen"] != float64(32) {
		return false
	}
	switch kdf["function"] {
	case "pbkdf2":
		c, _ := p["c"].(float64)
		return c > 0 && c <= 1<<24
	case "scrypt":
		n, _ := p["n"].(float64)
		r, _ := p["r"].(float64)
		parallel, _ := p["p"].(float64)
		return n >= 2 && r >= 1 && parallel >= 1 && n*r <= 1<<22 && n*r*parallel <= 1<<25
	default:
		return false
	}
}
