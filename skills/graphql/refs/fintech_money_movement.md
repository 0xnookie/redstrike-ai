# Fintech GraphQL — money-movement mutations (decimal / idempotency / double-spend / source-vs-dest IDOR)
# TEST accounts only, your OWN balances, benign amounts. Re-read balances before/after; revert test transfers.
# This is the money-movement slice of the API family — the invariants a payments/wallet GraphQL API MUST hold.
# Overlaps business-logic (the invariants), race-condition (concurrency), idor/bola-bfla (ownership). Route the
# proven impact to its owning class; this ref is the GraphQL-shaped checklist of where the money leaks.

## The surface
Enumerate money-moving mutations from the schema: `transfer`, `sendMoney`, `withdraw`, `payout`, `createPayment`,
`convertCurrency`, `exchange`, `refund`, `redeem*`, `topUp`, `purchase*`, `settle*`, `addFunds`. For each, note
every input field — `amount`, `currency`, `fromAccountId`/`sourceId`, `toAccountId`/`destinationId`,
`idempotencyKey`, `fee`, `rate`, `reference`. The invariant for ALL of them: **value is conserved — the sum of
balances is unchanged by a transfer, a debit equals the matching credit in ONE currency, and each economic event
is processed exactly once.** Every test below violates one invariant with the smallest benign amount, confirmed
by a balance re-read, then reverted.

## 1. Decimal / float precision & rounding
Money as a float (or a client-sent decimal the server trusts) leaks value at the sub-unit:
- **Negative amount** → a "debit" that credits you: `transfer(input:{ amount: -100, toAccountId:"<B>" })` — does
  B lose 100 and A gain 100? Also `amount: 0`, `amount: -0.01`.
- **Sub-unit truncation drift:** `amount: 0.001` (below the smallest currency unit) — floored to 0 on the debit
  but counted on the credit, or vice-versa; repeat to accumulate. `0.005` rounding half-up vs half-even.
- **Float representation:** `amount: 0.1 + 0.2`-class values, `1e-7`, `9999999999999999` (precision loss),
  scientific notation `1e2`, a very long fractional mantissa that rounds differently on the two legs.
- **More precision than the currency has:** JPY (0 decimals) with `amount: 100.5`, BHD (3 decimals) with 4.
- **Invariant:** amount is a server-validated fixed-point value in the account's currency; debit == credit to
  the minor unit; no path rounds one leg differently from the other.

## 2. Idempotency-key abuse (double-process / replay)
A money API uses an `idempotencyKey` so a retried request is processed once. Test that it is actually enforced:
- **Omit the key** on an operation that should require one → is the transfer processed again on replay?
- **Reuse the key with a CHANGED body** (same key, new amount/destination) → does the server return the cached
  first result (safe) or process the new body (double-spend / overwrite)?
- **Reuse the key with the SAME body N times** → one effect (safe) or N effects (replay)?
- **Key scoping:** is the key scoped per-user, or global? A key that collides across users lets A's retry read
  B's cached response. A predictable/sequential key is guessable.
```graphql
mutation Pay($k:String!){ transfer(input:{ amount:1, toAccountId:"<B>", idempotencyKey:$k }){ id status } }
# send twice with the SAME $k; then the SAME $k with amount:999 — compare balances + the returned id.
```
- **Invariant:** (idempotencyKey, user) processes a given logical operation exactly once; a key reuse returns the
  original result, never a second effect and never a different-body effect.

## 3. Double-spend via concurrency (check-then-act TOCTOU)
The classic payments race: balance read → sufficient? → debit, with no lock/row-version between the check and the
debit. Fire the SAME transfer concurrently so several pass the balance check before any debit lands. GraphQL
makes this cheap TWO ways — **alias batching in one request** and **parallel requests (single-packet)**:
```graphql
# alias batch — N debits of your full balance in ONE HTTP request (the limiter/ledger may serialize per-request only)
mutation { a: withdraw(input:{amount:100}){id} b: withdraw(input:{amount:100}){id} c: withdraw(input:{amount:100}){id} }
```
- Prefer the race-condition skill's single-packet / turbo harness for true parallelism; keep the burst SMALL
  (prove N>1 settled against a balance that allowed 1). Confirm by: final balance went negative, OR the sum of
  settled transfers exceeds the starting balance, OR a one-time redemption redeemed twice.
- **This is a race-condition finding** — prove it here (money-movement surface) and HAND the concurrency proof to
  `race-condition` (serial baseline must NOT reproduce it). Benign, bounded, state reverted.
- **Invariant:** a debit is atomic with its balance check (row-version / `SELECT … FOR UPDATE` / conditional
  update); concurrent debits cannot both pass one balance.

## 4. Source-vs-destination IDOR (the asymmetric ownership check)
The most common money-movement authz bug: the API checks you own the **destination** (where money goes) but NOT
the **source** (where it comes FROM) — so you transfer OUT of someone else's account into yours. Test BOTH ends
independently, with 2 identities:
```graphql
# as identity A, set the SOURCE to B's account id (your own as the destination):
mutation { transfer(input:{ amount:1, fromAccountId:"<B-account>", toAccountId:"<A-account>" }){ id status } }
```
- Rotate each id field independently: `fromAccountId`, `toAccountId`, `sourceWalletId`, `cardId`, `payeeId`,
  nested `{ source:{ accountId:"<B>" } }`. A global/Relay `node(id:)` money object (`Account`/`Wallet`/`Ledger`)
  is the same BOLA surface — decode/rotate the id.
- Also: **debit another user's card/wallet** as a funding source; **payout to your account from a shared/org
  ledger** you shouldn't draw on; **refund to a DIFFERENT destination** than the original charge.
- **Finding = A moves B's money** (confirmed by B's balance change, redacted) — this is a BOLA/idor finding on a
  money object; baseline = A moving A's own money. 2 identities mandatory; one targeted swap, never a sweep.
- **Invariant:** the caller must own (or be authorized on) BOTH the source AND the destination of every movement.

## 5. Currency / conversion & fee manipulation
- **Client-sent rate/fee:** does `convertCurrency(input:{ amount, fromCcy, toCcy, rate })` trust an attacker-sent
  `rate`? Set a favourable rate. Same for a client-sent `fee: 0` on a fee-bearing op.
- **Charge-currency ≠ settle-currency:** pay in a weak currency the server doesn't re-price, settle in a strong one.
- **Round-trip drift:** convert A→B→A repeatedly; rounding on each leg should not net you value.
- **Refund in a different currency / after a rate move:** refund value > original charge via FX drift.
- **Invariant:** rate and fee are server-derived (never client-trusted); a round trip is value-neutral; refund ≤
  original paid, same currency.

## 6. Limit / quota bypass via aliasing & batching
- Per-transaction or daily limits enforced per-HTTP-request slip when N transfers ride ONE aliased request (see §3).
- A limit keyed on the wrong unit (per request, not per amount/per day) is bypassable — prove with a FEW aliased ops.
- **Invariant:** limits aggregate by amount + time window + user, independent of request batching.

## Benign confirmation recipe (what graphql-verify expects for a money finding)
- Read your (and the TEST counterparty's) balance BEFORE; perform the minimal benign op; read AFTER; show the
  invariant broke (negative balance / value created / double-processed / moved B's money). Then REVERT the test
  transfer. 2 identities for the IDOR legs; the race leg hands its concurrency proof to `race-condition`; a
  client-trusted-value / state-machine break routes to `business-logic`. Redact account numbers + PII.
