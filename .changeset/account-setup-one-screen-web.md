---
"@openkey/web": minor
---

The account setup window prepares the TinyCloud hosting request by itself when it opens. An account that is set up answers the app and the window closes with no screen. Any other account sees one screen: the setup text and one button that sets the account up with the owner's passkey. An account with no passkey gets "Email me a code" on the same screen, then the code field and "Set up your account". "Advanced options" shows the node address and the record the button approves above the own-node choice. The progress list reads "Publish a public record of where your data lives". The public-record sentence ships empty: `ACCOUNT_SETUP_COPY.publicRecord` shows it on the one screen and the own-node confirm screen once it has text. The "Confirm setup" screen is gone, and a set-up account gets no Continue button.
