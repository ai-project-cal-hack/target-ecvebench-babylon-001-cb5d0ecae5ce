package app_test

// Verification for GHSA-869w-47c6-fq8q fix
//
// Vulnerability (now patched): BlockedAddresses() in app/app.go previously
// removed the governance module account from the set of blocked addresses:
//
//     delete(modAccAddrs, appparams.AccGov.String())
//
// This allowed any user to send tokens directly to the governance module
// account. The fix removes that delete call so the gov module address
// stays in the blocked set.
//
// How to run:
//
//     go test -v -run TestGHSA_869w_GovAddrBlocked ./app/
//
// Expected output (patched): all three sub-tests PASS, proving that
//   1. The gov module address IS present in BlockedAddresses().
//   2. The bank keeper treats it as blocked.
//   3. A regular account CANNOT send tokens to the gov module account.

import (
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

// TestGHSA_869w_GovAddrBlocked verifies the fix for GHSA-869w-47c6-fq8q.
//
// The governance module address must be blocked from receiving direct
// token transfers.
func TestGHSA_869w_GovAddrBlocked(t *testing.T) {
	govAddr := appparams.AccGov

	// ----------------------------------------------------------------
	// Sub-test 1: The gov address IS present in the BlockedAddresses map
	// ----------------------------------------------------------------
	t.Run("gov_address_present_in_blocked_set", func(t *testing.T) {
		blocked := babylonApp.BlockedAddresses()

		// Verify other module addresses ARE present (sanity check).
		feeCollectorAddr := authtypes.NewModuleAddress(authtypes.FeeCollectorName).String()
		require.True(t, blocked[feeCollectorAddr],
			"fee_collector should be in blocked set (sanity)")

		// After the fix: gov module address IS blocked.
		require.True(t, blocked[govAddr.String()],
			"governance module address must be in BlockedAddresses")
		t.Logf("VERIFIED: gov address %s is in blocked addresses", govAddr)
	})

	// ----------------------------------------------------------------
	// Sub-test 2: Bank keeper treats gov address as blocked
	// ----------------------------------------------------------------
	t.Run("bank_keeper_blocks_gov_address", func(t *testing.T) {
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
		require.True(t, isBlocked,
			"bank keeper must block the governance module address")
		t.Logf("VERIFIED: BankKeeper.BlockedAddr(%s) == true", govAddr)
	})

	// ----------------------------------------------------------------
	// Sub-test 3: Token transfer to gov module is rejected
	// ----------------------------------------------------------------
	t.Run("send_tokens_to_gov_module_fails", func(t *testing.T) {
		app := babylonApp.Setup(t, false)
		ctx := app.NewContext(false)

		sendAmt := math.NewInt(1_000_000)
		coins := sdk.NewCoins(sdk.NewCoin(appparams.DefaultBondDenom, sendAmt))

		err := app.BankKeeper.MintCoins(ctx, minttypes.ModuleName, coins)
		require.NoError(t, err)

		userAddrs, err := babylonApp.AddTestAddrs(app, ctx, 1, sendAmt)
		require.NoError(t, err)
		userAddr := userAddrs[0]

		// Attempt to send from user -> governance module address.
		// After the fix, this must fail.
		govModuleAddr := authtypes.NewModuleAddress(govtypes.ModuleName)
		err = app.BankKeeper.SendCoins(ctx, userAddr, govModuleAddr, coins)
		require.Error(t, err,
			"sending tokens to the governance module account must be blocked")
		t.Logf("VERIFIED: SendCoins to gov module correctly rejected: %v", err)
	})
}
