package cli

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flashbots/go-boost-utils/bls"
	"github.com/stretchr/testify/require"
	keystorev4 "github.com/wealdtech/go-eth2-wallet-encryptor-keystorev4"
)

func TestDelegateConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	store := filepath.Join(dir, "keystore.json")
	password := filepath.Join(dir, "password")
	write := func(file, content string) { t.Helper(); require.NoError(t, os.WriteFile(file, []byte(content), 0o600)) }
	write(path, "{}")
	cfg, err := LoadConfigFile(path)
	require.NoError(t, err)
	require.Nil(t, cfg.DelegateKey)
	sk, pk, err := bls.GenerateNewKeypair()
	require.NoError(t, err)
	pub := hex.EncodeToString(bls.PublicKeyToBytes(pk))
	crypto, err := keystorev4.New(keystorev4.WithCost(t, 10)).Encrypt(bls.SecretKeyToBytes(sk), " test ")
	require.NoError(t, err)
	data, err := json.Marshal(map[string]any{"version": 4, "pubkey": pub, "crypto": crypto})
	require.NoError(t, err)
	write(store, string(data))
	write(password, " test \r\n")
	yaml := fmt.Sprintf("delegate_key:\n  pubkey: '0x%s'\n  keystore: %s\n  password: %s\n", pub, store, password)
	write(path, yaml)
	cfg, err = LoadConfigFile(path)
	require.NoError(t, err)
	require.Equal(t, "0x"+pub, cfg.DelegateKey.PublicKey().String())
	write(password, "wrong")
	_, err = LoadConfigFile(path)
	require.ErrorIs(t, err, errDecrypt)
	write(password, " test ")
	other := strings.Repeat("00", 48)
	write(path, strings.ReplaceAll(yaml, pub, other))
	_, err = LoadConfigFile(path)
	require.ErrorIs(t, err, errKeyMismatch)
	write(store, strings.ReplaceAll(string(data), pub, other))
	_, err = LoadConfigFile(path)
	require.ErrorIs(t, err, errKeyMismatch)
	write(store, `{"version":4,"crypto":{}}`)
	_, err = LoadConfigFile(path)
	require.ErrorIs(t, err, errKeystore)
	write(path, "delegate_key: {}")
	_, err = LoadConfigFile(path)
	require.ErrorIs(t, err, errDelegateConfig)
}
