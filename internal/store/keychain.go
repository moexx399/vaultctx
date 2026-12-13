package store

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

// KeychainService is the service name tokens are stored under in the OS
// credential store.
const KeychainService = "vaultctx"

// KeychainTokens stores tokens in the OS credential store: the macOS
// Keychain, the Secret Service (e.g. GNOME Keyring or KWallet) on Linux, or
// the Windows Credential Manager. Each token is a JSON secret whose account
// is Prefix/name, so separate vaultctx homes do not share tokens.
type KeychainTokens struct {
	Service string
	Prefix  string
}

func (k *KeychainTokens) account(name string) string {
	return k.Prefix + "/" + name
}

// Load implements TokenStore.
func (k *KeychainTokens) Load(name string) (*Token, error) {
	data, err := keyring.Get(k.Service, k.account(name))
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("keychain: %w", err)
	}
	var t Token
	if err := json.Unmarshal([]byte(data), &t); err != nil {
		return nil, fmt.Errorf("keychain: %w", err)
	}
	return &t, nil
}

// Save implements TokenStore.
func (k *KeychainTokens) Save(name string, t *Token) error {
	data, err := json.Marshal(t)
	if err != nil {
		return err
	}
	if err := keyring.Set(k.Service, k.account(name), string(data)); err != nil {
		return fmt.Errorf("keychain: %w", err)
	}
	return nil
}

// Delete implements TokenStore.
func (k *KeychainTokens) Delete(name string) error {
	err := keyring.Delete(k.Service, k.account(name))
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("keychain: %w", err)
	}
	return nil
}

// Rename implements TokenStore. The credential store has no rename, so the
// token is copied to the new name and then removed from the old one.
func (k *KeychainTokens) Rename(from, to string) error {
	t, err := k.Load(from)
	if err != nil || t == nil {
		return err
	}
	if err := k.Save(to, t); err != nil {
		return err
	}
	return k.Delete(from)
}
