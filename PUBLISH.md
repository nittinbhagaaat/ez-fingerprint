# Publishing Guide (`ez-fingerprint`)

Follow these exact steps to build, locally verify, and publish `ez-fingerprint` to the public npm registry.

---

## 1. Install Dependencies, Typecheck, and Build

```bash
npm install
npm run typecheck
npm run build
```

Verify that `dist/` contains ESM (`.js`), CommonJS (`.cjs`), and TypeScript declaration (`.d.ts`, `.d.cts`) files for both `client` and `server`:

```bash
ls -la dist/
```

---

## 2. Inspect the Package Contents (`npm pack`)

Preview exactly which files will be included in the published tarball (controlled by the `"files"` whitelist in `package.json`):

```bash
npm pack --dry-run
```

To test the packed tarball in a separate local project before publishing:

```bash
# 1. Create a local .tgz archive inside the package repository
cd /Users/nitinbhagat/Everything/web/web_fingerprint.js
npm pack

# 2. Create (or cd into) a separate test project and install the generated tarball
mkdir -p /Users/nitinbhagat/Everything/web/ez-fingerprint-test-app
cd /Users/nitinbhagat/Everything/web/ez-fingerprint-test-app
npm init -y
npm install express /Users/nitinbhagat/Everything/web/web_fingerprint.js/ez-fingerprint-1.0.0.tgz
```

*(When you finish testing, you can remove `/Users/nitinbhagat/Everything/web/web_fingerprint.js/ez-fingerprint-1.0.0.tgz` and `/Users/nitinbhagat/Everything/web/ez-fingerprint-test-app`.)*

### Alternative: Test Locally with `npm link`

```bash
# Inside the package repository
cd /Users/nitinbhagat/Everything/web/web_fingerprint.js
npm link

# Inside your separate test project
mkdir -p /Users/nitinbhagat/Everything/web/ez-fingerprint-test-app
cd /Users/nitinbhagat/Everything/web/ez-fingerprint-test-app
npm init -y
npm link ez-fingerprint
```

When finished testing with `npm link`, unlink cleanly:

```bash
cd /Users/nitinbhagat/Everything/web/ez-fingerprint-test-app
npm unlink ez-fingerprint

# (Optional) Remove the global symlink
cd /Users/nitinbhagat/Everything/web/web_fingerprint.js
npm unlink -g ez-fingerprint
```

---

## 3. Run the Local Demo App

```bash
node examples/basic-app/server.js
```

Open `http://localhost:3000` in Chrome, Safari, or Edge and test both **Register Fingerprint** and **Login with Fingerprint**.

---

## 4. Check Package Name Availability & Update Metadata

Before publishing, confirm `ez-fingerprint` (or your chosen package name) is available on npm, and update `"author"`, `"repository"`, `"homepage"`, and `"bugs"` in `package.json`:

```bash
npm view ez-fingerprint
```

*(If `npm view` returns `404 Not Found`, the name is available.)*

---

## 5. Authenticate with npm

Log in to your npm account (creates/refreshes your auth token in `~/.npmrc`):

```bash
npm login
npm whoami
```

---

## 6. Publish to the Public npm Registry

Run the final pre-publish checks and publish publicly (`prepublishOnly` automatically runs `clean`, `typecheck`, and `build`):

```bash
npm publish --access public
```

If npm returns **`E403: Two-factor authentication or granular access token with bypass 2fa enabled is required`**:

1. Enable **Two-Factor Authentication (2FA)** for **Authorization and Publishing** in your [npmjs.com Account Settings](https://www.npmjs.com/settings/~/tfa), then re-authenticate and publish with your 6-digit OTP code (or interactive browser prompt):
   ```bash
   npm login
   npm publish --access public --otp=123456
   ```
2. **Or** create a **Granular Access Token** in [npmjs.com Access Tokens](https://www.npmjs.com/settings/~/tokens) with **Read and write** permissions and **"Bypass two-factor authentication (2FA)"** checked, then configure it in your local `~/.npmrc` (never commit tokens to git):
   ```bash
   npm config set //registry.npmjs.org/:_authToken=YOUR_GRANULAR_TOKEN
   npm publish --access public
   ```

Verify the published package on npm:

```bash
npm view ez-fingerprint
```
