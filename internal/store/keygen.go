package store

import "context"

// GenerateTPMKey returns a verified, user-wrapped key for external provisioning.
// It is independent of the currently selected store and FOB_STORE_KEY.
func GenerateTPMKey(ctx context.Context) ([]byte, error) {
	keeper := tpm{}
	wrapped, err := keeper.newKey(ctx)
	if err != nil {
		return nil, err
	}
	id, err := keeper.identity(ctx, wrapped)
	if err != nil {
		return nil, err
	}
	defer id.clear()
	// encrypt also verifies decryption using this key before returning.
	if _, err := id.encrypt(ctx, []byte("fob TPM enrollment")); err != nil {
		return nil, err
	}
	return wrapped, nil
}
