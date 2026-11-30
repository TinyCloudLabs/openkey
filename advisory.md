# DRAFT — private advisory to the better-auth maintainers (NOT SENT)

Status: draft only. Do not file, publish, or comment publicly. Private advisory route only.

---

**Affected**: `better-auth`, `emailOTP` plugin — `src/plugins/email-otp/routes.ts`, `atomicVerifyOTP`
**Observed in**: 1.6.10 (the version OpenKey pins); the same shape is present wherever `atomicVerifyOTP`
is `findVerificationValue` → `deleteVerificationByIdentifier` → compare.
**Severity (reporter's view)**: high — one-time codes can be replayed concurrently, and `allowedAttempts`
does not bound guessing.

## Summary

`atomicVerifyOTP` is not atomic. It reads the stored verification row, deletes it **without checking how
many rows the delete removed**, and only then compares the submitted code. Two things follow when several
verifications of one code are in flight at the same time:

1. **One code, N sessions.** Every concurrent request reads the row before any delete lands, so each one
   compares successfully and each one goes on to create a session. The code is single-use only against
   sequential traffic.
2. **`allowedAttempts` does not hold.** A wrong code deletes the row and re-creates it with
   `attempts + 1`, where `attempts` was read before the delete. Concurrent wrong guesses all read the
   same starting value, so their increments overwrite each other: N parallel guesses are all evaluated
   and the stored count ends at 1. Repeating the burst keeps the count at 1 indefinitely, so the per-code
   attempt limit never stops an attacker who guesses in parallel. With a 6-digit code and a 5-minute
   lifetime, the only remaining bound is the request rate limit.

`checkVerificationOTP` (`/email-otp/check-verification-otp`) has the same lost-increment behaviour through
`updateVerificationByIdentifier`, and `changeEmailEmailOTP` repeats the read-then-delete shape inline.

## Reproduction (sketch)

Against any adapter, with `allowedAttempts: 3`:

```
POST /email-otp/send-verification-otp { email, type: "sign-in" }       # one code
await Promise.all(Array.from({ length: 10 }, () => POST /sign-in/email-otp { email, otp: code }))
# observed: 10 × 200, 10 distinct session tokens
await Promise.all(Array.from({ length: 10 }, () => POST /sign-in/email-otp { email, otp: wrong }))
# observed: all 10 evaluated; the stored verification value ends ":1"; the real code still signs in
```

## Suggested fix

Make the grade and its consequence one conditional statement, so the delete count (or update count) is the
gate:

- **Consume**: `DELETE FROM verification WHERE id = $id AND value = $expected RETURNING …`, and treat a
  zero-row result as "already used" — never delete first and compare after.
- **Count**: increment the attempt counter in the same statement that compares the code (one
  `UPDATE … RETURNING`, or a `SELECT … FOR UPDATE` plus the update in one statement), so no increment can
  be lost and no guess can be evaluated after the limit is reached.
- Adapters without a conditional write need a documented equivalent (a transaction with row locking);
  silently falling back to read-then-write re-opens both holes.

A count-gated delete alone fixes (1) but not (2): the attempt counter still needs to move in the same
operation that compares the code.

## Reporter's mitigation

The reporting deployment grades every submitted code ahead of the plugin in a single SQL statement
(`SELECT … FOR UPDATE` feeding two data-modifying CTEs: spend the row, or raise its attempt count), and
hands the plugin a fresh single-use value for the one request that consumed the code. This leaves the
plugin's own verification unable to succeed more than once. It is a local workaround, not a fix for other
users.

## Disclosure

Private report only. No public issue, comment, or commit message describing the race before a fixed
release exists. Happy to test a patch against the reproduction above.
