# Ethereal — Security Audit Findings


**Report codename:** Green Rabbit

**Contract:** `Ethereal`

**File:** `Test/src/Test.sol`

**Size:** 295 lines · 1 contract · 1 interface

**Compiler:** pragma `^0.8.0` (built and checked under solc `0.8.28`)

**Dependencies:** OpenZeppelin Contracts v5.7.0

**Date:** 2026-08-30

---

Ethereal is an ERC-721 vault where users deposit a fixed amount of ETH and receive an NFT representing that deposit. Later, the NFT can be burned to withdraw the deposit, minus a fee. The fee can be paid in ETH or wstETH, depending on the collection the NFT belongs to.

The main issue is how the contract handles timing. Important details about a deposit are not stored when the user makes the deposit. Instead, the contract reads them from storage when the NFT is redeemed. Since this storage is controlled by the owner, the owner can change these values after users have already deposited their ETH. This creates the three critical issues identified as C-01, C-02, and C-03.

The other two critical issues, C-04 and C-05, involve owner-only functions that can remove or swap the wstETH used as backing. These functions are not required for the vault to operate and create unnecessary risks.

There are also problems with the project setup. No tests are included, and the repository currently does not build because of incorrect library and import configuration. The test configuration points to the wrong lib folder, and the required OpenZeppelin remapping is missing. The existing test also refers to a missing `Counter.sol` file.

---

## Findings

### C-01 — The owner can change a collection's asset type after tokens are minted

**File:** `Test/src/Test.sol` (L105–118, L166–170, L201–205)
**Severity:** Critical

**Description:** `collections[…].ethereum` decides whether a gem is backed by ETH or by wstETH. The contract reads it twice: once at mint, to choose between `_mintEth` and `_mintWstEth`, and again at redemption in `redeem` (L201). Nothing links the two reads. `updateCollection` can rewrite the flag whenever the owner wants, with no checks.

So if the owner flips the flag after people have already minted, every existing token in that collection goes down the wrong branch on redemption. The stored balance is still the number recorded at mint, but it now gets paid out in the other asset. The asset that actually backs those tokens sits in the contract with no way to reach it, and a different group of depositors pays for the mismatch out of their own pool.

**Auditor Comment / Recommendation:** Record the asset type on the token itself at mint. Add an `ethereum` field to `Metadata` and have `redeem` read that, never the live `collections[...]` entry. Also take `ethereum` out of `updateCollection` altogether — it should not be changeable once a collection has live tokens. Emit an event on every admin write to a `Collection` so changes can be seen from outside.

---

### C-02 — ETH fees and wstETH fees go into the same counter, which is paid out in ETH

**File:** `Test/src/Test.sol` (L59, L179, L190, L259–263)
**Severity:** Critical

**Description:** There is one `uint256 public fees`. `_redeemEth` adds ETH to it and `_redeemWstEth` adds wstETH to it. These are different assets worth different amounts, and the contract treats them as the same number.

`withdrawFees` then sends `fees` as native ETH to `payout`. Every wstETH redemption raises that ETH counter without putting any ETH into the contract, so the owner's withdrawal comes out of the principal belonging to ETH depositors. The more wstETH volume the protocol does, the further the ETH pool goes short. Meanwhile the wstETH fees the owner actually earned have no withdrawal function at all and just sit there.

Worth noting this needs no mistake and no bad intent from the owner. It happens during normal use.

**Auditor Comment / Recommendation:** Split the counter into `ethFees` and `wstEthFees`, each only touched by its own redemption path, and give each one its own withdrawal function. Use `SafeERC20.safeTransfer` on the wstETH side. Add an invariant test checking that the contract's ETH balance always covers ETH-backed principal plus `ethFees`, and the same for the wstETH side.

---

### C-03 — The redemption fee has no cap, applies retroactively, and can be front-run

**File:** `Test/src/Test.sol` (L93–103, L120–128, L177, L188)
**Severity:** Critical

**Description:** Neither `createGem` nor `updateGem` checks `_redeemFee`, and both redemption paths read the fee from storage at the time of redemption rather than using the rate that applied when the user minted.

Set `redeemFee = 10000` and the fee is 100%: the user burns their NFT and gets nothing, with the whole deposit moving into owner-withdrawable fees. Set it above 10000 and `balance - redeemFee` underflows and reverts, which locks redemption for that gem type permanently.

Because the rate is read at execution time, the owner can also raise the fee in a transaction ordered ahead of someone's pending `redeem` and take the difference.

Separately, the comment on the struct says "3 decimals: 100 = 1%" but the code divides by `1e4`, which is 4 decimals. The comment is wrong by a factor of ten.

**Auditor Comment / Recommendation:** Add a `constant MAX_REDEEM_FEE = 2500` (25%) and enforce it in `createGem` and `updateGem`. Store `redeemFee` on the token's `Metadata` at mint so later changes can't reach back and affect tokens that already exist. Fix the comment.

---

### C-04 — `approveWstEth` hands unlimited wstETH allowance to any address

**File:** `Test/src/Test.sol` (L265–268)
**Severity:** Critical

**Description:** `approveWstEth(address _spender)` approves `type(uint256).max` wstETH to whatever address the owner passes in. No allowlist, no cap, no event. One call, then a second transaction, and the entire wstETH backing for every gem holder is gone. A stolen owner key is enough.

This also appears to be the only way wstETH can leave the contract at all, which is why the legitimate wstETH fees from C-02 are stuck without it. A bounded job is being done with an unbounded tool.

**Auditor Comment / Recommendation:** Delete this function. Replace it with the `withdrawWstEthFees()` described in C-02, which can only move the earned fee amount and only to the known `payout` address.

---

### C-05 — The backing token address can be changed after deposits exist

**File:** `Test/src/Test.sol` (L61, L249–252)
**Severity:** Critical

**Description:** `wstETH` is a normal mutable `address`, not `immutable`, and `setWstEth` only checks it isn't zero.

Point it somewhere else after gems are minted and two things happen. The real wstETH balance is stranded, because nothing in the contract can reach it once the pointer moves. And `_redeemWstEth` starts paying out whatever token now lives at the new address, which could be a worthless one the owner deployed themselves. The raw `.call{value: msg.value}("")` in `_mintWstEth` also goes to the new address, so incoming deposits can be redirected too.

**Auditor Comment / Recommendation:** Make `wstETH` `immutable`, set it once in the constructor with a zero-address check, and delete `setWstEth`. Nothing in the deposit or redemption flow needs this address to change after deployment.

---

### H-01 — Redemption by an approved operator always reverts, and would pay the wrong person if it didn't

**File:** `Test/src/Test.sol` (L174, L187, L198–206)
**Severity:** High

**Description:** `redeem` checks permission with `_checkAuthorized`, which in OZ v5.7.0 passes for the token owner, an approved address, or an operator approved for all. Both redemption paths then call `safeTransferFrom(msg.sender, address(this), _tokenId)`. That's the public ERC-721 function, and it reverts with `ERC721IncorrectOwner` unless `msg.sender` is the actual current owner.

The result is that approvals don't work. Any marketplace escrow, smart account, or vault that holds a gem through an approval can never redeem it.

There's a second problem sitting behind the first. The payout goes to `msg.sender`, not to `ownerOf(tokenId)`. If someone later "fixes" this by only changing the `from` argument in the transfer, the revert turns into theft: an approved operator redeems someone else's gem and keeps the money.

**Auditor Comment / Recommendation:** Decide what the access model is meant to be and write it down. Drop the transfer-to-self step entirely, since `_burn` doesn't need the contract to hold the token first. Pay `ownerOf(tokenId)`, never `msg.sender`, no matter who is allowed to trigger the redemption.

---

### H-02 — The ETH payout sends a space as calldata, which locks out contract holders

**File:** `Test/src/Test.sol` (L181–182)
**Severity:** High

**Description:** The payout line is `msg.sender.call{value: amount}(" ")`. That's a single space character, not empty calldata. Any calldata at all sends the call to the recipient's `fallback` function instead of `receive`. A contract that only implements the usual `receive() external payable {}` has no `fallback`, so the call reverts and that holder can never get their deposit out.

This never shows up if you only test with EOAs, which is how it survives to production.

**Auditor Comment / Recommendation:** Send `""` instead. Replace the single-space `require` message with a named custom error. Add a test that mints to a helper contract with only `receive()` and redeems from it.

---

### H-03 — Gems can be repointed and re-priced after creation, with no bounds checking

**File:** `Test/src/Test.sol` (L93–103, L120–128, L161–170)
**Severity:** High

**Description:** `updateGem` overwrites a gem's `collection` and `denomination` in place. Neither `createGem` nor `updateGem` checks that `_collection` is smaller than `collections.length`.

Change a gem's collection and future mints go into a different asset pool, while tokens already minted still carry the old collection id. You end up with two economically different sets of tokens sharing one gem id. Changing `denomination` while someone's `mint` is pending makes their value check fail. An out-of-range `_collection` reverts inside `mint` with a panic rather than a useful error.

**Auditor Comment / Recommendation:** Check `_collection` is in range and `_denomination != 0` when writing. Remove `collection` and `denomination` from what `updateGem` can change. If either needs to change, cease the old gem and create a new one, so tokens that already exist keep meaning what they meant.

---

### H-04 — Return values from wstETH `transfer` and `approve` are thrown away

**File:** `Test/src/Test.sol` (L14–16, L194, L267)
**Severity:** High

**Description:** The `IwstETH` interface declares `transfer` and `approve` with no return value, but the real functions return `bool`. Because the interface says there's nothing to return, Solidity doesn't check anything. A token that returns `false` instead of reverting looks like success.

In `_redeemWstEth` that means the NFT gets burned and the redemption is marked done while the user receives nothing.

This isn't exploitable against the hardcoded Lido address today, since Lido reverts rather than returning `false`. It becomes live the moment `setWstEth` (C-05) points at something else. The interface also gives no sign that anyone thought about the return value.

**Auditor Comment / Recommendation:** Drop the hand-written interface calls and use OpenZeppelin's `SafeERC20.safeTransfer` and `forceApprove`, which handle both bool-returning and void-returning tokens correctly.

---

### M-01 — `Pausable` is inherited and enforced but never exposed

**File:** `Test/src/Test.sol` (L4, L22, L158)
**Severity:** Medium

**Description:** `mint` has `whenNotPaused` on it, but nothing ever calls `_pause()` or `_unpause()`. `paused()` returns `false` for the life of the contract. There is no emergency stop.

**Auditor Comment / Recommendation:** Add `pause()` and `unpause()` behind `onlyOwner`. Deliberately leave `redeem` unpausable so users can always get out, and say so in the docs.

---

### M-02 — Both mint paths mint the token before writing its metadata

**File:** `Test/src/Test.sol` (L135–152)
**Severity:** Medium

**Description:** `_mintEth` and `_mintWstEth` both call `_safeMint`, which calls the recipient's `onERC721Received` hook, before `metadata[tokenId_]` is written. During that callback the token exists but reports a zero balance and the wrong collection.

The `nonReentrant` guard on `mint` and `redeem` stops anyone extracting value this way, but the recipient can still call `transferFrom`, `approve`, or `tokenURI` on a token whose metadata is temporarily wrong.

**Auditor Comment / Recommendation:** Write the metadata and finish the wstETH deposit before calling `_safeMint`, so the token never exists in an unbacked state. Don't rely on the reentrancy guard for this.

---

### M-03 — `withdrawFees` clears state after the external call and has no guard

**File:** `Test/src/Test.sol` (L259–263)
**Severity:** Medium

**Description:** ETH goes out to `payout` before `fees` is set to 0, and this is the only value-moving function without `nonReentrant`. The constructor sets `payout` to `msg.sender`, so if the owner is a contract — the default setup — it can re-enter and loop.

**Auditor Comment / Recommendation:** Zero the counter before the call and add `nonReentrant`. Do this as part of the fee split from C-02.

---

### M-04 — One-step ownership transfer, and `renounceOwnership` is still live

**File:** `Test/src/Test.sol` (L22, L66)
**Severity:** Medium

**Description:** Plain `Ownable` transfers ownership in a single transaction, so one typo strands control forever. `renounceOwnership` is still callable, and here that would also strand accrued fees and kill `ceaseGem`, `setPayout`, and any pause function added later.

**Auditor Comment / Recommendation:** Use `Ownable2Step` and override `renounceOwnership` to revert. Given how much power the owner keeps even after the other fixes, consider a multisig or timelock.

---

### M-05 — `tokenURI` drops the existence check

**File:** `Test/src/Test.sol` (L241–243)
**Severity:** Medium

**Description:** The override leaves out `_requireOwned(tokenId)`. Burned or never-minted ids quietly return collection 0's `baseURI` with the id appended instead of reverting. That's not how ERC-721 Metadata is supposed to behave.

**Auditor Comment / Recommendation:** Put `_requireOwned(_tokenId)` back at the top of the override, and clear `metadata[_tokenId]` on burn (see L-06) so nothing stale survives redemption.

---

### M-06 — The contract claims ERC-4906 support it doesn't have

**File:** `Test/src/Test.sol` (L5, L22)
**Severity:** Medium

**Description:** `ERC721URIStorage` is inherited but does nothing here: `_setTokenURI` is never called and `tokenURI` is fully overridden. Its `supportsInterface` still reports ERC-4906 (`0x49064906`), which tells indexers the contract emits `MetadataUpdate` events. It never emits one.

**Auditor Comment / Recommendation:** Either drop the extension and use plain `ERC721`, or emit `BatchMetadataUpdate` from `updateCollection` when `baseURI` changes.

---

### M-07 — The creation functions accept configurations that make no sense

**File:** `Test/src/Test.sol` (L71–103)
**Severity:** Medium

**Description:** `createCollection` and `createGem` validate nothing. `_denomination == 0` allows unlimited free zero-value mints. Setting `validator = true` with `validatorAddress = address(0)` creates a collection nobody can ever mint from, because `msg.sender` is never zero, and the contract gives no warning.

**Auditor Comment / Recommendation:** Check `_denomination != 0`, check `_collection` is in range, and check the validator flag against the validator address. Use named custom errors.

---

### M-08 — The wstETH deposit has no minimum-received check

**File:** `Test/src/Test.sol` (L143–152)
**Severity:** Medium

**Description:** Measuring the balance before and after is the right approach, but nothing checks the difference is greater than zero. A deposit that silently returns nothing still mints a valid NFT recording a zero balance. `_mintWstEth` also inherits Lido's daily staking rate limit, which surfaces as a bare revert with no explanation.

**Auditor Comment / Recommendation:** Revert on a zero delta with a named error, and document the Lido rate limit for anyone integrating.

---

### M-09 — The validator gate limits who mints, not who receives; checks run in an odd order

**File:** `Test/src/Test.sol` (L161–170)
**Severity:** Medium

**Description:** The validator check controls who can call `mint`, but `_recipient` is still whatever the caller passes, so a validator can mint to anyone. It's unclear whether that's intended.

Separately, the `msg.value` and validator checks run before the `active` check, which wastes gas on calls that were never going to work and reads backwards.

**Auditor Comment / Recommendation:** Decide the recipient policy and enforce it. Move the `active` check first. Cache `gems[_id]` and the collection in memory instead of reading storage repeatedly.

---

### L-01 — No SPDX license identifier

**File:** `Test/src/Test.sol` (L1) · **Severity:** Low

Confirmed by compiling — it's solc 0.8.28's only warning on this file. Add `// SPDX-License-Identifier: MIT` (or `UNLICENSED`) as line 1.

### L-02 — Floating pragma, and a hardcoded mainnet-only wstETH address

**File:** `Test/src/Test.sol` (L2, L61) · **Severity:** Low

`^0.8.0` is misleading, since OZ v5.7.0 needs `^0.8.24` anyway. The hardcoded wstETH address means deploying anywhere but mainnet quietly points at an address with no code. Pin the pragma and pass `wstETH` in through the constructor.

### L-03 — The fee comment is wrong by a factor of ten

**File:** `Test/src/Test.sol` (L43, L177, L188) · **Severity:** Low

The comment says 3 decimals; the code divides by `1e4`. Add a named `FEE_DENOMINATOR` constant and fix the comment.

### L-04 — No events on any admin change

**File:** `Test/src/Test.sol` (L105–128, L249–268) · **Severity:** Low

`updateCollection`, `updateGem`, `setWstEth`, `setPayout`, `withdrawFees`, and `approveWstEth` all change important state silently. Nobody watching from outside can see a fee change or a payout redirect. Emit old and new values on every write.

### L-05 — Hand-written string helpers duplicate library code

**File:** `Test/src/Test.sol` (L270–294) · **Severity:** Low

`append` and `toString` reimplement `string.concat` and OpenZeppelin's `Strings.toString`, which the contract already pulls in. Delete both and use the library.

### L-06 — Metadata isn't cleared on burn, and the NFT round-trip is unnecessary

**File:** `Test/src/Test.sol` (L173–196) · **Severity:** Low

`collection` and `gem` survive the burn, so burned tokens keep answering getters. The `safeTransferFrom` to the contract before burning isn't needed and is what causes H-01. Remove the transfer and `delete metadata[_tokenId]` after payout.

### L-07 — Struct layout and repeated storage reads waste gas

**File:** `Test/src/Test.sol` (L32–63) · **Severity:** Low

`Gem` and `Metadata` could pack into fewer slots, worth roughly 40,000 gas per mint. `mint` reads the same storage six times instead of caching it in memory.

### L-08 — Revert messages say nothing

**File:** `Test/src/Test.sol` (various) · **Severity:** Low

`require(success, " ")` and the other string reverts give no information. Use custom errors with context.

---

### I-01 — The repository doesn't build, and the contract has no tests

**File:** `Test/foundry.toml`, `Test/test/Test.t.sol` · 

**Severity:** Informational

See the Testing section below.

### I-02 — Unused functions in `IwstETH`

**File:** `Test/src/Test.sol` (L9–20) · **Severity:** Informational

Four of the seven declared functions and both events are never used. Looks like an unfinished ETH-to-wstETH valuation feature. Check against the spec, then remove or finish it.

### I-03 — `onERC721Received` selector is recomputed by hand

**File:** `Test/src/Test.sol` (L245–247) · **Severity:** Informational

It's correct, but `ERC721Holder` already provides this, and a typo here would fail silently.

### I-04 — Redundant supply counter and inconsistent getter names

**File:** `Test/src/Test.sol` (L58, L232–238) · **Severity:** Informational

`circulatingGems` duplicates what `ERC721Enumerable.totalSupply()` would give you, and the getter names don't consistently match the variables behind them.

### I-05 — No NatSpec and no recovery function

**File:** contract-wide · **Severity:** Informational

Nothing documents the ETH-in / wstETH-out asymmetry or the fee precision, and there's no way to recover tokens sent here by mistake. Any recovery function must exclude wstETH and ETH.

### I-06 — The production contract lives in `Test/src/Test.sol`

**File:** filename · **Severity:** Informational

The name collides with `forge-std`'s `Test` contract and confuses tooling. Rename it to `src/Ethereal.sol`.

---

## Testing

There are no tests for `Ethereal`. `Test/test/Test.t.sol` imports `../src/Counter.sol`, which doesn't exist, so it can't compile. `Test/foundry.toml` sets `libs = ["lib"]`, which resolves to `Test/lib/` containing only `forge-std`, while OpenZeppelin sits in the repository root with nothing mapping the two together.

Four of the findings above (H-01, H-02, C-02, C-03) would have turned up in an afternoon of ordinary unit testing, before anyone did a manual review.

---

## Final Words

Do not deploy as it stands. Fix every critical and high finding, re-audit the changed code, and build the test suite above before this goes near mainnet. The design underneath is sound and the code is clean enough to fix quickly. Nothing here is rotten. With deposit-time snapshotting in place and the two owner escape hatches removed, this becomes a contract worth putting real money in.

---

*Independent security review · Ethereal (`Test/src/Test.sol`) · 2026-08-30 · Findings checked against OpenZeppelin Contracts v5.7.0, compiled with solc 0.8.28. This review covers the contract as read on the date above. It is not a warranty, an endorsement, or financial advice, and does not certify that the contract is free of defects.*
