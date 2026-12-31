# Xianyu Lock user guide

[Project home](README.en.md) · [中文](USER_GUIDE.md)

Start with a disposable file. All five steps work offline. Screen capture may produce a black window on protected platforms, so the instructions below include the expected result at each step.

[Practice file](#encrypt-your-first-file) · [Settings](#home-and-settings) · [Vault](#password-vault) · [Mapping](#fingerprint-key-mapping) · [Messaging](#secure-communication) · [Moving devices](#moving-to-a-new-device) · [Troubleshooting](#troubleshooting)

## Encrypt your first file

Create an empty folder and save a text file called `demo.txt` containing a harmless sentence. Keep this original until you have verified the recovered file.

| Step | Action | Check |
| --- | --- | --- |
| Record the original | Open Hash from the home search and calculate SHA-256 for the file | Keep the full hexadecimal digest |
| Encrypt | Choose file encryption, select the file, leave the defaults and confirm a disposable passphrase | Check the input filename and length before starting |
| Save | Choose a new name such as `demo.vsc` and wait for completion | Find the file in the destination. Inspect the result first if the app cannot confirm the write |
| Recover | Leave the page. Open file decryption, select the saved ciphertext again and enter the same passphrase | Save to `restored.txt` and wait for both decryption and saving to finish |
| Compare | Calculate SHA-256 on the recovered file with the same encoding | The original and restored lengths and digests match. The ciphertext normally has a different digest |

If you chose a key file, you need its original bytes. Generating a new file with the same name produces a different key. Repeat the exercise from the backup location before using the workflow for important data.

If a desktop save is interrupted or the destination changes, the app may keep the previous version. When you see “Check the previous version”, show hidden files in the original folder and look for the exact filename shown. Copy it to a new location before checking it. If there are several reminders, use the arrows beside the page number to browse them. Closing the dialog keeps all remaining reminders for the next launch. Dismissing it removes only the private filename record and leaves your files untouched.

## Home and settings

- Search by task from Home, or use Ctrl+K or ⌘K on desktop. Pin frequently used tools and edit the shortcut order.
- Change language, theme, density and defaults in Settings. New defaults leave the parameters of existing encrypted data intact.
- Restart the app completely after changing the input mode. Allowing paste for message text can still leave restrictions in place for passphrases, private keys and OTP seeds.
- Switching apps, locking the screen or leaving a page can clear sensitive input. Return to the original page after choosing a document and wait for the filename to appear.
- If screen sharing or recording shows a blank window, describe the platform, version, steps and sanitized error instead. Never send real credentials, recovery keys, private keys, QR codes or vaults.

## Text and file encryption

1. Open the text or file tool and select encryption. Choose input files through the system picker.
2. Select an algorithm profile and provide a passphrase, key file, or supported key credential. First validate a small round trip with the default configuration.
3. Encrypt and save the result separately from the original. After a successful save, test decryption.
4. Select the ciphertext and matching credentials for decryption, then compare the recovered content. Wrong credentials, truncation, or modification may cause authentication failure.

You can import UTF-8 text files. Long results show a short preview. Saving as TXT writes the complete result. Choose a protected location for decrypted text because anyone with access to that file can read it.

Android grants read access to individual documents through the system picker. If Android denies access, File Crypto, private-key import, and attachment sending offer to reopen the picker so you can choose which file to grant access to.

Keep the only original copy intact until recovery has been verified. Budget storage for the original, ciphertext, recovered output, and temporary writes during large-file operations.

## Password vault

1. Open the vault tool, create a vault, set its primary credential, and save the vault file and required recovery materials.
2. Unlock it and add a record. Enter metadata such as name, account, and URL, and use native sensitive input for secret fields.
3. Use record actions to view, edit, or copy a secret. Authorization, reauthentication, and locking depend on settings and platform support.
4. Before importing CSV/TSV, verify column mapping and the target vault. These source files contain plaintext secrets and should stay in controlled local storage.
5. Prefer the encrypted transfer workflow for another device. Verify that the recipient can unlock the result before handling old copies.
6. Lock the vault before leaving the device. Changes to window, input, or session security boundaries can reject higher-risk operations and lock or destroy sessions.

If the app cannot confirm that it cleared the clipboard, your secret may still be there. Clear it manually before copying again. If the app says the counter for a one-time code (HOTP) has advanced, avoid generating another code.

Back up primary credentials and key files separately. The application cannot recover ciphertext without the required credentials.

## Steganography and media

Choose a carrier, check capacity, then provide the payload and required credentials. Decode the result immediately to verify it. Transfer the original file to avoid re-encoding by image hosts, messengers, or media platforms. Use encryption workflows for confidential payloads. Steganography does not provide a reliable undetectability guarantee.

## Secure communication

1. Open secure communication on a supported device and initialize the local identity and persistent storage.
2. Choose a pairing method available to both sides. Verify safety codes through a trusted channel before confirming the contact.
3. Configure a channel. LAN requires reachability. File transport requires exchanging exported files. Mailbox, relay, and public contact cards require appropriate services and authorization.
4. Exchange test messages and inspect reception, confirmation, and recovery states. Resolve unavailable-channel conditions as instructed. An exported message does not imply delivery to the recipient.

Self-hosting does not replace contact identity verification. Treat pairing materials, routing capabilities, and recovery data as sensitive.

## Fingerprint key mapping

1. Open **Fingerprint key mapping** and create a mapping. Keep the recovery package and recovery key separate, then verify with your device. Each new mapping uses a fresh random factor, even for the same fingerprint.
2. Choose **Original key** or **Passphrase-derived key**. The latter also asks you to enter and confirm a passphrase. Each file contains a directly usable 32-byte key. Even a space changes the second key without an error. **Anyone with either file can use it without further verification.**
3. For passwords, select the password option (**Derive with Face ID** on supported devices), enter your passphrase and purpose, and complete system verification. Back up the profile after changing password options. Those options do not affect either key file.
4. Import the profile or recovery package next time. On another device, import the package, choose **Rebind from recovery package**, enter the recovery key and verify on that device. If password settings have since changed, load your latest profile afterwards. Compare key-file hashes before retiring the original device.

**Face verification** is available from the same tool. Search for **Face ID** or **face recognition**. After creating or importing a mapping, select **Verify mapping with Face ID** or **Verify this mapping** to check that your device can unlock it. No file is created. Export and derivation each require a fresh check. If biometrics are locked or not yet enrolled, follow the system instructions and select **Check again**.

iOS shows Face ID or Touch ID. Android chooses an eligible strong biometric and can use face recognition only if it meets Class 3. The app cannot require face recognition alone. Windows Hello may accept a PIN. The app cannot establish that two devices verified the same person. Bind only on devices where you trust all enrolled methods. Reinstallation and enrollment changes may require recovery.

## Other tools

- **Hash/HMAC** lets you copy the full Hex or Base64 value. Verify the source, algorithm and encoding before comparing. HMAC also requires matching keys.
- **Shamir** supports pasting one share per line with the paste menu or keyboard shortcut while masked. Confirm the threshold, test recovery with a disposable secret and store shares separately.
- **OTP** supports TOTP periods of 3 to 300 seconds in the authenticator. Check shorter periods with your provider. Protect seeds and recovery materials and keep HOTP counters in sync.
  If the authenticator reaches its recovery copy limit, check your backup first. On the unlock screen, choose “Clean up older recovery copies” and review the count and size before confirming. If the main file is missing, review the recovery copies first. After restoring a copy, unlock it again and check your HOTP counters with your provider.
- **VeraCrypt** supports browsing FAT12/16/32. Work with a copy of the container. For files larger than 64 MiB, the browser exports and hashes only the first 64 MiB. Keep the original.
- **Public space** lets anyone with the link download the file. Check the destination and encrypt sensitive content locally before sharing. The service may receive data even if you cancel an upload.

## Keys, signatures and recipients

| Task | Tool | What to share |
| --- | --- | --- |
| Let someone check who signed a file | Generate a signing key and sign the original message | Original file, signature and public key. Verify the public key fingerprint separately |
| Encrypt for a recipient | Verify the recipient's encryption public key before use | Only the ciphertext. The recipient uses their private key locally |
| Compare two downloads | Hash the complete files with the same algorithm | A digest obtained from a trusted source |

ML-DSA-65 keys are for signatures. Choose supported ECC or SM2 recipient keys for encryption. Verify using the same purpose as the original signature. Editing a file can change its encoding or line endings.

## Moving to a new device

1. Keep a working copy of the old app and data. Older releases and development builds have no automatic migration path. If package IDs overlap, use a second device to avoid replacing the only working installation.
2. Back up required credentials separately. Export the full encrypted vault. For mappings keep the recovery package, independent key, current profile and the original passphrase for combined mode. Handle OTP accounts and messaging identity separately.
3. Import as a new vault. Close and unlock it again, then read a known record. Restore the original mapping and compare the digests of each key file you actually use.
4. Download the copy from cloud storage on the new device. Read it back completely and check the contents. Partial exports, previews and filenames alone cannot confirm recovery.
5. Retire the old device only after recovery succeeds. If a CSV or TSV transfer is necessary, use controlled local storage. After verifying the import, remove plaintext copies including trash and synchronized copies.

## Troubleshooting

| Symptom | First check |
| --- | --- |
| Authentication fails | Confirm the format, input type, exact spacing, case and key file. Compare ciphertext digests before and after transfer |
| Version conflict or rollback warning | Keep both versions, check their origin and contents, and avoid overwriting either one |
| The selected file never appears | Return to the original page and grant access again. Download cloud documents locally first |
| Saving was interrupted | Keep the source. Inspect the destination for a partial file before retrying with a new name |
| Mapping verification succeeds but the key differs | Check the original factor, mode, profile and passphrase. Creating a mapping generates a fresh factor |
| The channel accepted the message | Ask the recipient to confirm receipt. Reading requires separate evidence |
| A tool is disabled | Check the platform, device lock, biometric enrollment, protected memory or network requirements shown by the app |

See [security reporting](SECURITY.md) before sharing a problem report.
