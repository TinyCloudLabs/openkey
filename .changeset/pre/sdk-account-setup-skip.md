---
"@openkey/sdk": minor
---

`setupAccount()` can resolve with `{ outcome: 'skipped' }` when the owner chooses Skip on OpenKey's account setup step, and a sign request whose setup step the owner skipped rejects with the refusal code `ACCOUNT_SETUP_SKIPPED` (the app asks again without hosting the account's spaces). Apps that switch on `outcome` or on refusal codes should handle the new values.
