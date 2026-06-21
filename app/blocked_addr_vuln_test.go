package app_test

// Reproduction for GHSA-869w-47c6-fq8q
//
// Vulnerability: BlockedAddresses() in app/app.go explicitly removes the
// governance module account from the set of blocked addresses (line 880):
//
//     delete(modAccAddrs, appparams.AccGov.String())
//
// In Cosmos SDK the "blocked addresses" map is passed to the bank keeper so
// that it refuses direct token transfers TO module accounts.  By deleting
// the governance module address from that map, any user can send tokens
// directly to the governance module account, bypassing the protection that
// normally prevents accidental or malicious deposits into protocol-internal
// module accounts.
//
// How to run:
//
//     go test -v -run TestGHSA_869w_GovAddrNotBlocked ./app/
//
// Expected output (vulnerable): all three sub-tests PASS, proving that
//   1. The gov module address is missing from BlockedAddresses().
//   2. The bank keeper does not treat it as blocked.
//   3. A regular account can send tokens to the gov module account.
//
// After the fix (gov address kept in the blocked set) sub-tests 1-3
// would FAIL, confirming the vulnerability is patched.

import (
	"fmt"
	"testing"

	"cosmossdk.io/log"
	"cosmossdk.io/math"
	dbm "github.com/cosmos/cosmos-db"
	sdk "github.com/cosmos/cosmos-sdk/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	govtypes "github.com/cosmos/cosmos-sdk/x/gov/types"
	"github.com/stretchr/testify/require"

	babylonApp "github.com/babylonlabs-io/babylon/v4/app"
	appparams "github.com/babylonlabs-io/babylon/v4/app/params"
	testsigner "github.com/babylonlabs-io/babylon/v4/testutil/signer"
	checkpointingtypes "github.com/babylonlabs-io/babylon/v4/x/checkpointing/types"
	minttypes "github.com/babylonlabs-io/babylon/v4/x/mint/types"
)

// TestGHSA_869w_GovAddrNotBlocked reproduces GHSA-869w-47c6-fq8q.
//
// The governance module address should be blocked from receiving direct
// token transfers, but BlockedAddresses() explicitly removes it.
func TestGHSA_869w_GovAddrNotBlocked(t *testing.T) {
	govAddr := appparams.AccGov // authtypes.NewModuleAddress(govtypes.ModuleName)

	// ----------------------------------------------------------------
	// Sub-test 1: The gov address is absent from the BlockedAddresses map
	// ----------------------------------------------------------------
	t.Run("gov_address_missing_from_blocked_set", func(t *testing.T) {
		blocked := babylonApp.BlockedAddresses()

		// Verify other module addresses ARE present (sanity check).
		feeCollectorAddr := authtypes.NewModuleAddress(authtypes.FeeCollectorName).String()
		require.True(t, blocked[feeCollectorAddr],
			"fee_collector should be in blocked set (sanity)")

		// The vulnerability: gov module address is NOT blocked.
		_, found := blocked[govAddr.String()]
		require.False(t, found,
			fmt.Sprintf("VULN: governance module address %s is NOT in BlockedAddresses – "+
				"any user can send tokens to it", govAddr))
		t.Logf("CONFIRMED: gov address %s missing from blocked addresses", govAddr)
	})

	// ----------------------------------------------------------------
	// Sub-test 2: Bank keeper does not treat gov address as blocked
	// ----------------------------------------------------------------
	t.Run("bank_keeper_allows_gov_address", func(t *testing.T) {
		tbs, err := testsigner.SetupTestBlsSigner()
		require.NoError(t, err)
		blsSigner := checkpointingtypes.BlsSigner(tbs)

		appOpts, cleanup := babylonApp.TmpAppOptions()
		defer cleanup()

		app := babylonApp.NewBabylonAppWithCustomOptions(t, false, blsSigner, babylonApp.SetupOptions{
			Logger:             log.NewTestLogger(t),
			DB:                 dbm.NewMemDB(),
			InvCheckPeriod:     0,
			SkipUpgradeHeights: map[int64]bool{},
			AppOpts:            appOpts,
		})

		isBlocked := app.BankKeeper.BlockedAddr(govAddr)
		require.False(t, isBlocked,
			"VULN: bank keeper does not block the governance module address")
		t.Logf("CONFIRMED: BankKeeper.BlockedAddr(%s) == false", govAddr)
	})

	// ----------------------------------------------------------------
	// Sub-test 3: Demonstrate an actual token transfer to gov module
	// ----------------------------------------------------------------
	t.Run("send_tokens_to_gov_module_succeeds", func(t *testing.T) {
		app := babylonApp.Setup(t, false)
		ctx := app.NewContext(false)

		// Fund a regular user account.
		sendAmt := math.NewInt(1_000_000)
		coins := sdk.NewCoins(sdk.NewCoin(appparams.DefaultBondDenom, sendAmt))

		err := app.BankKeeper.MintCoins(ctx, minttypes.ModuleName, coins)
		require.NoError(t, err)

		userAddrs, err := babylonApp.AddTestAddrs(app, ctx, 1, sendAmt)
		require.NoError(t, err)
		userAddr := userAddrs[0]

		// Attempt to send from user -> governance module address.
		// With the vulnerability, this succeeds.  After the fix it
		// should return an error such as "… is not allowed to receive funds".
		govModuleAddr := authtypes.NewModuleAddress(govtypes.ModuleName)
		err = app.BankKeeper.SendCoins(ctx, userAddr, govModuleAddr, coins)
		require.NoError(t, err,
			"VULN: sending tokens to the governance module account should have been blocked but succeeded")

		// Verify the balance arrived.
		bal := app.BankKeeper.GetBalance(ctx, govModuleAddr, appparams.DefaultBondDenom)
		require.True(t, bal.Amount.GTE(sendAmt),
			fmt.Sprintf("VULN: gov module account received %s tokens", bal.Amount))
		t.Logf("CONFIRMED: successfully sent %s to gov module account %s (balance now %s)",
			coins, govModuleAddr, bal)
	})
}
