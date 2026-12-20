# IPAFetcher

An iOS app plus Swift package that decrypts App Store IPA files (FairPlay)
and talks to the private App Store endpoints to fetch IPAs.

The decryption engine is a pure Swift port of the open fairplay-decrypt
research implementation (`core.py`) and londek/ipadecrypt's `internal/fairplay`,
`internal/macho` and `internal/pipeline`. The store client is a port of
majd/ipatool (MIT). No Apple device or jailbreak is needed for decryption.

## Layout

```
Sources/IPAFetcherCore/     Swift package (platform-independent core)
  ByteSource.swift            byte source abstraction, errors
  MachO.swift                 Mach-O / FAT parsing, encryption info
  SINF.swift                  SINF atom parsing
  FairPlay.swift              page-key derivation + binary decryption
  Crypto.swift                portable AES-128 and MD5
  Deflate.swift               streaming raw deflate on zlib
  Zip.swift                   streaming ZIP reader/writer, CRC-32
  IPADecryptor.swift          IPA planning, filtering, assembly
  IPAInspector.swift          post-decrypt verification, Info.plist
  StoreClient.swift           App Store HTTP client (login/2FA, lookup/search,
                              versions, purchase, download)
  IPAPackager.swift           injects iTunesMetadata.plist + SINF into downloads
Tests/IPAFetcherCoreTests/  unit + end-to-end fixture tests
Tests/Fixtures/             encrypted IPAs made by the Python reference
Scripts/make_fixtures.py    regenerates the fixtures
App/                        SwiftUI iOS app (Xcode project)
.github/workflows/build.yml CI: Linux tests, macOS app build, tag releases
```

## Build

### Core package (Linux or macOS)

```bash
apt-get install -y zlib1g-dev     # Linux only; zlib ships with Xcode SDKs
swift build
swift test
```

### iOS app

Needs Xcode 15+ (macOS):

```bash
xcodebuild -project App/IPAFetcher.xcodeproj -scheme IPAFetcher \
  -configuration Release -sdk iphoneos -derivedDataPath build \
  CODE_SIGNING_ALLOWED=NO
```

CI does this on `macos-15` and uploads an unsigned `IPAFetcher.ipa` artifact.
Sign it with your own certificate/provisioning profile before installing
(for example with Sideloadly, AltStore, TrollStore or a developer cert).

The app's bundle ID is `app.jackfruit2857.elephant6281`, matching the
provisioning profile used for development.

## Usage

The app has two tabs.

### App Store tab

1. Sign in with your Apple ID (and the 6-digit 2FA code when asked). The
   session and a stable device GUID are kept in the Keychain.
2. Search by name or bundle ID. Selecting an app loads its **version history**
   from the store.
3. **Lấy license** takes an App Store URL, a numeric id (`id123456789`) or a
   bundle ID, looks the app up and acquires its license, reporting whether it
   was new or already owned.
4. Pick **Mới nhất** (latest) or a specific version from the history, then
   **Tải**. The app acquires the license, downloads the IPA, injects
   `iTunesMetadata.plist` and the SINF records, and (optionally) decrypts it
   right away with your saved credential.

If Apple refuses the login on iOS (expected for most accounts, see below),
IPA fetching still works from a `StoreClient.Session` obtained elsewhere.

### Decrypt tab

1. Create a 16-byte credential for your Apple ID once, on a computer, with
   [ipadecrypt](https://github.com/londek/ipadecrypt) `bootstrap`. The credential
   is tied to the Apple ID: it only decrypts apps that account owns.
2. In the app, tap **Nhập credential.bin** and pick the file. It is stored in the
   Keychain (this device only, never backed up).
3. Tap **Chọn file IPA** and pick an IPA from Files or iCloud Drive. The file is
   copied into the app's `Import` folder first (a picker's security scope can be
   revoked mid-job), and the decrypted result is written to `Export` as
   `<name>.decrypted.ipa`, shareable from the same screen.

Options: decrypt every FAT slice (arm64 + arm64e) or keep the Watch app.

The app keeps two folders in its Documents directory, listed in both tabs and
also visible in the Files app (`UIFileSharingEnabled`):

| Folder | Contents |
|---|---|
| `Import` | IPAs picked from Files/iCloud and IPAs downloaded by the App Store tab |
| `Export` | Decrypted IPAs, ready to share or sign |

Files can also be dropped straight into either folder through the Files app.

## What decryption supports

- Regular App Store apps: 4 KB FairPlay pages, page keys from SUPF/SUPP,
  SINF priv record unwrapped with the account credential.
- FAT binaries with several slices (arm64, arm64e) with `allSlices`.
- Both SINF generations and page-key files (`.supf`, `.v5.supf`, `.supp`,
  `.v4.supp`), preferring the newest.

### Not supported

- Apps with a new `SC_Info` license format the reference implementation does
  not handle either. These fail with `Unsupported: ...`.
- armv7 (32-bit) slices, which need an older pipeline.
- Apple Arcade apps unless you also import the account's Arcade credential
  (the app reads it if present via `Credentials.arcade`, the UI currently only
  imports the standard one).
- IPAs you do not own with the account that made the credential.

## Store client limits (important)

`StoreClient` ports the HTTP flow of ipatool: URL bag, authenticate,
iTunes lookup/search, `buyProduct` and `volumeStoreDownloadProduct`.

**Signing in from iOS is expected to fail.** Apple's authenticate endpoint no
longer accepts a plain HTTP login for most accounts: ipatool has to emulate
Apple's own framework to produce an accepted request, and that cannot be done
in pure Swift on iOS. So:

- `StoreClient.login` sends the same request ipatool sends (including the
  store pod redirect and 2FA retry) and returns a clear error when Apple
  refuses it.
- If you have credentials from a successful login elsewhere (dsid, password
  token, storefront), construct a `StoreClient.Session` directly and use
  `lookup`, `versions`, `purchase` and `download`.

Downloaded IPAs are completed with `IPAPackager`, which writes
`iTunesMetadata.plist` and the SINF records exactly like ipatool, so they are
ready for the decrypt engine.

## Security notes

- Credentials live in the Keychain with
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`: no iCloud backup, no export.
- Password tokens are never written to disk by the app.
- Decrypted IPAs contain the app's code. Use this for apps you legally own;
  do not redistribute decrypted IPAs.
- The AES/MD5 implementations are for format compatibility, not new security.

## App icon

`App/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png` is a generated
1024x1024 icon (gradient tile, download arrow, tray), wired through
`ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon`.

## Release policy

Tags follow `vX.Y`:

- **vX** increases for a new feature (and Y resets to 0).
- **Y** increases only for bug fixes, keeping X.

Examples: `v1.0` first release, `v1.1` a fix, `v2.0` after a new feature.
Pushing a `v*` tag runs CI and publishes the IPA artifact as a GitHub release.

## Credits and licenses

- [londek/ipadecrypt](https://github.com/londek/ipadecrypt) (MIT): FairPlay pipeline.
- [majd/ipatool](https://github.com/majd/ipatool) (MIT): App Store client flow.
- EthanArbuckle/fairplay-decrypt: reference algorithm and test fixture generator.

This repository is Apache-2.0 (see `LICENSE`).
