DLPS SYSTEM — SECURE FLASK BUILD (PHASE 2)
==========================================

INCLUDED
- Flask dashboard with username/password login.
- Passwords stored as secure hashes.
- WebAuthn/passkey second factor using platform authenticator.
- Compatible with Windows Hello when enabled on the Windows device.
- Browser may request face, fingerprint or device PIN depending on device setup.
- Server stores public-key credential material, not face images or biometric templates.
- Private Data Bot remains in a sandboxed iframe without dashboard data access.
- Existing dashboard and sample upload workbook retained.

IMPORTANT FIRST RUN
1. Extract the ZIP.
2. Open the folder in VS Code.
3. Open terminal in this folder.
4. Run:
       py -m venv .venv
       .venv\Scripts\activate
       python -m pip install -r requirements.txt
       python app.py
5. Open EXACTLY:
       http://localhost:5000
   Do not use http://127.0.0.1:5000 for this WebAuthn setup; the relying-party
   identifier and expected origin are configured for localhost.
6. On first launch create the administrator account.
7. The next screen registers your Windows Hello/platform passkey.
8. On later sign-ins, enter password and then verify with the registered device.

IF YOU ALREADY CREATED AN ACCOUNT IN PHASE 1
- The existing database is retained. Sign in with the existing username/password.
- After password validation, you will be prompted to register a passkey before
  dashboard access if no passkey is registered.
- If you need a completely fresh test account, stop the server and back up/delete
  the instance folder. This deletes local login accounts and registered passkeys.

TROUBLESHOOTING
- Update Edge or Chrome and Windows.
- Configure Windows Hello under Windows Settings > Accounts > Sign-in options.
- If browser says no authenticator is available, configure Windows Hello or use
  a device with a supported platform authenticator.
- Visit via localhost:5000, not an IP address.
- Use a current browser. Localhost is treated as a secure context for WebAuthn.

SECURITY LIMITATIONS
- This is a local prototype, not a certified DLP/security product.
- WebAuthn verifies a device authenticator with user verification. It cannot force
  the authenticator to use face recognition specifically; Windows Hello may use
  face, fingerprint or PIN depending on configuration.
- The local Flask development server is not for public internet exposure.
- Production deployment requires HTTPS, secure cookies, rate limiting, account
  recovery, audit logging, backups and independent penetration testing.
- Dashboard file processing still occurs in the browser. The bot iframe receives
  no dashboard DOM access, uploaded file objects or dashboard data API.
