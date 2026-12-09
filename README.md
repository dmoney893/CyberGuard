# CyberGuard

 # Authors:

1. Daniel Gron
2. Brenda Galdamez
3. Bazal Khan
4. Jeantonio Stsurin
5. Juan Ventura

# System Access

Live Application: https://cyberguard-omega-sable.vercel.app

Source Code: https://github.com/dmoney893/CyberGuard

Application Releases: https://github.com/dmoney893/CyberGuard/releases

CyberGuard is available as a web-based application. Users can access general cybersecurity tools without installing additional software or creating an account.

Users can register their own accounts directly through the website. No shared administrator credentials are required for general application testing.

Advanced device scanning and system monitoring require the CyberGuard desktop agent for the user's operating system. Website activity monitoring requires the CyberGuard Chrome extension.

# Highlights

1. Centralized cybersecurity dashboard
2. Guest and authenticated user access
3. Phishing detection
4. Gmail integration
5. Website security analysis and activity monitoring
6. Chrome browser extension
7. File, password, phone number, and email address
8. Local device scanning
9. System performance monitoring
10. Application network activity monitoring
11. Windows startup application management
12. Cybersecurity assistant
13. Cybersecurity news and saved articles
14. Security reports and activity history
15. Organization-based Team Security
16. Windows and macOS desktop agents

# Project Overview

CyberGuard is an integrated cybersecurity platform developed by Computer Science students at Farmingdale State College as part of their senior capstone project. The application was designed to help individuals and organizations identify potential cybersecurity threats, monitor digital activity, and improve their overall security awareness through a centralized and accessible platform.

As technology continues to advance, cybersecurity threats such as phishing emails, malicious websites, compromised credentials, suspicious files, and unauthorized system activity have become increasingly common. Many users lack the technical knowledge or resources necessary to identify these threats effectively. Existing cybersecurity solutions may also require multiple separate applications, making security management more complicated for everyday users.

CyberGuard addresses these challenges by combining multiple cybersecurity tools into a single application. Users can analyze suspicious emails, evaluate websites, check potentially compromised information, monitor local device activity, and receive guidance on cybersecurity-related questions. The platform also provides cybersecurity news to help users remain informed about emerging threats and industry developments.

The application supports both guest and authenticated users. Guest users can access general cybersecurity tools without creating an account, while registered users can access additional functionality, save supported security activity, and use advanced device monitoring features.

CyberGuard uses a hybrid architecture consisting of a web-based frontend, a hosted backend, a database, a browser extension, and a locally installed desktop agent. The browser extension enables website activity monitoring, while the desktop agent provides access to local system information that cannot normally be accessed through a web browser. The desktop agent connects to the website through a pairing process that requires user interaction.

The platform also incorporates Team Security, allowing organizations to establish website protection rules, manage members, review shared security findings, publish security notices, and monitor supported organizational security activity. Privacy considerations are incorporated through consent-based information sharing and separation of personal and organizational data.

The primary objective of CyberGuard is to make cybersecurity tools more accessible while providing users with practical resources to identify potential threats and make informed security decisions. CyberGuard is intended to complement existing security solutions rather than replace professional antivirus software or enterprise security systems.

# System Architecture

CyberGuard consists of five primary components:

1. Frontend: Provides the user interface and access to cybersecurity features.
2. Backend: Processes application requests, performs security analysis, and communicates with supported external services.
3. Database and Authentication: Manages user authentication, supported activity history, and organization-related information.
4. Browser Extension: Monitors website activity and applies supported website protection rules.
5. Desktop Agent: Runs locally on the user's computer and provides access to supported device scanning and system monitoring capabilities.

The frontend is hosted on Vercel, the backend is hosted on Render, and Supabase provides authentication and database services.



# Windows Desktop Agent

When installing CyberGuard on Windows, Microsoft Defender SmartScreen may display a "Windows protected your PC" warning. This may occur because CyberGuard is currently distributed without a digital code-signing certificate.

If you encounter this warning:
1. Click More info.
2. Click Run anyway.
3. Then follow the installation process

## Mac desktop agent (Apple Silicon test build)

The agent runs locally; the website and hosted backend cannot access a computer's
processes without it. Download the Mac ZIP from Settings, extract it, move
CyberGuard Agent.app to Applications, and open it. Keep its window open.
This build is ad hoc signed for testing, not Developer ID signed or notarized;
macOS may block downloaded copies. Intel Macs need a separate build.

If macOS displays **“CyberGuard Agent Not Opened”** / **“Apple could not verify”**,
click **Done** (not Move to Trash). For the team's known test download, open
**Apple menu → System Settings → Privacy & Security**, scroll to the CyberGuard
blocked notice, choose **Open Anyway**, authenticate if requested, and confirm
**Open**. This is normally a one-time approval for that copy; updates may need
approval again. If the notice is missing, attempt to open the app again and return
to Settings. School-managed Macs may require IT approval. Do not disable Gatekeeper.
See [Apple's instructions](https://support.apple.com/en-us/102445).

Click **Open CyberGuard Website** in the agent, then copy its pairing code into
Device Scanner. The app uses the first free port from 8765 through 8775 and opens
the website with `?agentPort=PORT`. You can also enter the port shown in the app
in the website's pairing form. Codes expire after five minutes and are single use.
Allow browser permission to connect to apps on this device when requested.
Refreshing the website currently requires pairing again.

The desktop agent permits this exact PR branch preview for pre-merge testing:
`https://cyberguard-git-feature-mac-agent-installer-dmoney893.vercel.app`.
Open Device Scanner there manually and use the port shown in the app. This is
an explicit desktop-agent exception, not a wildcard preview rule, and does not
change the browser extension's separate account-linking allowlist.

Build on Apple Silicon using a Python 3.13 installation that includes Tkinter:

```bash
python3.13 -m venv .venv-agent
.venv-agent/bin/python -m pip install -r installer/requirements-mac.txt
.venv-agent/bin/python scripts/build-mac-agent.py
```

The build produces `dist/mac/CyberGuard Agent.app` and a ZIP containing ClamAV,
starting definitions, licenses, and the matching upstream source archive.
The full ZIP exceeds GitHub's 100 MB file limit: distribute it as a GitHub Release
asset named `CyberGuard-Agent-mac-arm64.zip` on release `mac-agent-v1.2.0`.
The download button defaults to that release URL; `VITE_MAC_AGENT_DOWNLOAD_URL`
can override it. Publish the release before merging the download-link change.
It does not deploy the website. After rebuilding, test opening the app from Finder,
pairing, device checks, System Guardian, and a malware scan.

The Mac app includes ClamAV 1.5.5 and its dependencies/certificates. On first launch
it copies starting definitions to the user's Library/Application Support/CyberGuard
folder and updates them automatically with FreshClam. Failed updates keep the last
working definitions and retry after six hours. The engine runs as a separate local
process; testers do not need Homebrew, Python, or manual ClamAV setup.
Startup Applications management is currently Windows-only.

For a local frontend on port 5173 and an agent on port 8766:

```bash
CYBERGUARD_AGENT_PORT=8766 .venv-agent/bin/python src/local_scanner/cyberguard_agent.py
# In another terminal:
VITE_AGENT_URL=http://127.0.0.1:8766 npm run dev -- --port 5173 --strictPort
```

Public Mac release requires a Developer ID signing/notarization workflow and
testing a downloaded copy on a separate Mac. Do not describe this test ZIP as
notarized. The included ClamAV source archive and license notices must remain in
the distributed ZIP. The build downloads pinned official release assets and verifies
their SHA-256 hashes before extracting; it does not run a system-wide installer.

CyberGuard is a React + Vite frontend with a FastAPI (Python) backend. The **Email Scanner** checks emails for phishing and reports a risk score, a classification (`SAFE` / `PHISHING`), a confidence value, and a plain-English explanation of why.


# User Registration

1. Navigate to the official CyberGuard website.
2. Select Sign Up.
3. Enter the required account information.
4. Complete the registration process.
5. Verify your email address if prompted.
6. Log in to access authenticated features.

# User Login

1. Navigate to the official CyberGuard website.
2. Select Log In.
3. Enter your registered email address and password.
4. Access the logged-in dashboard.

# Guest Dashboard
Users who are not logged in can access the following Quick Security Tools:

1. Website Tracker
2. Email Scanner
3. Security Checker
4. Cyber Assistant
5. CyberTech News
6. Device Scanner and System Guardian are displayed separately as account-required security tools.

# Security Checker

Security Checker provides users with tools to evaluate potentially suspicious information.

Supported checking categories include:

1. Files
2. Passwords
3. Phone numbers
4. Email addresses

Users select the appropriate security checking tool, enter the required information or upload a supported file, and review the available security results.

Security results should be treated as indicators of potential risk rather than guarantees that an item is safe or malicious.

# Device Scanner
Device Scanner allows authenticated users to perform supported local device security checks.

# System Guardian
System Guardian provides users with information about their local computer's activity and performance.

Supported functionality includes:

1. CPU monitoring
2. Memory monitoring
3. Disk monitoring
4. GPU monitoring, where supported
5. Running process monitoring
6. Application network activity
7. Process termination, where supported
8. Security activity monitoring
9. Startup application management
10. Users must log in and connect the CyberGuard desktop agent before accessing local system information.

# Reports
The Reports feature allows authenticated users to review supported security activity and findings.
Reports provide a centralized location for reviewing available historical security information.
Organization administrators can access supported shared member reports when members have accepted the applicable information-sharing disclosure.

# Settings
The Settings page provides access to supported account and application preferences, as well as desktop agent downloads.


## Using the Email Scanner
Open the app and go to **Email Scanner** (`/email-scanner`). Choose one of two modes. Each scan handles up to 50 emails.

### Option 1: Paste emails manually
No account needed.

1. Click **Paste emails manually**.
2. Fill in the sender address, and optionally the subject, body and any links (one per line).
3. Click **Add to queue**. Repeat for each email.
4. Click the analyze button to scan the whole queue.

### Option 2: Connect Gmail
1. Click **Connect Gmail account** and sign in with Google.
2. Tick the messages you want to scan from your inbox list.
3. Click the analyze button.

CyberGuard requests `gmail.modify` so it can read messages and move emails you choose to Trash from the scan results. It never sends mail or permanently deletes anything; trashed messages stay recoverable in Gmail for 30 days.

### Reading the results
- **Risk score** (0–100): higher means more likely phishing.
- **Classification**: `SAFE` or `PHISHING`.
- **Explanation**: the indicators found, such as urgency language or requests for credentials.

## Running it on a new device

### Prerequisites
- [Node.js](https://nodejs.org) 18 or newer (includes npm)
- [Python](https://www.python.org/downloads/) 3.10 or newer
- Git

### 1. One-time setup
Open a terminal in the project root (the `CyberGuard` folder).

Create the backend's Python virtual environment and install its packages:

**Windows (PowerShell):**
```powershell
python -m venv src\backend\.venv
src\backend\.venv\Scripts\python.exe -m pip install -r src\backend\requirements.txt
```

**macOS / Linux:**
```bash
python3 -m venv src/backend/.venv
src/backend/.venv/bin/python -m pip install -r src/backend/requirements.txt
```

Then install the frontend packages (same on every OS):
```bash
npm install
```

Finally, add your settings to `src/backend/.env` and the root `.env` (see [Configuration](#configuration)).

### 2. Run the app
From the project root, on Windows, macOS or Linux:
```bash
npm run dev:all
```
This starts the frontend and the backend together in one terminal. `npm run backend` picks the right virtual environment Python for your OS automatically (`.venv\Scripts\python.exe` on Windows, `.venv/bin/python` on macOS/Linux).

- Frontend: http://localhost:5173
- Backend health check: http://localhost:8000/api/health should show `{"status":"healthy"}`. Interactive API docs are at http://localhost:8000/docs.

Stop both with `Ctrl+C`.

To run them in separate terminals instead, use `npm run backend` in one and `npm run dev` in the other.

## Configuration

Backend settings are read from environment variables or from `src/backend/.env`. Put your Google credentials in `src/backend/.env`. `.env` is git-ignored, so your secret stays local.

| Variable | Default | Purpose |
|---|---|---|
| `GOOGLE_CLIENT_ID` | *(empty)* | Google OAuth client ID (Gmail mode) |
| `GOOGLE_CLIENT_SECRET` | *(empty)* | Google OAuth client secret (Gmail mode) |
| `GOOGLE_REDIRECT_URI` | `http://localhost:8000/api/email/oauth/callback` | Must exactly match a redirect URI registered in Google Cloud |
| `GOOGLE_WEB_RISK_API_KEY` | *(empty)* | Google Web Risk API key used by Website Tracker and the browser extension |
| `FRONTEND_ORIGIN` | `http://localhost:5173` | Allowed frontend origin (CORS and OAuth return check) |
| `SESSION_TTL_MINUTES` | `30` | How long a Gmail session lasts |
| `SUPABASE_URL` | *(empty)* | Supabase project URL used for authentication and website history |
| `SUPABASE_ANON_KEY` | *(empty)* | Public Supabase key used by the frontend and backend token validation |
| `SUPABASE_SERVICE_ROLE_KEY` | *(empty)* | Server-only Supabase key used by the backend to write website history |

To point the frontend at a backend on a different address, set `VITE_API_BASE_URL` (default `http://localhost:8000`) in a `.env` file in the project root. The frontend Supabase client reads `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` from that same file.

Keep all backend credentials in `src/backend/.env`; never copy them into the frontend or extension files. The service-role key is especially sensitive and must never be exposed to the browser. The root `.env` is only for frontend-safe values such as `VITE_API_BASE_URL`, `VITE_SUPABASE_URL`, and `VITE_SUPABASE_ANON_KEY`.

### Browser extension and Website Tracker

For testers, Website Tracker has a **Download Chrome extension ZIP** link. Extract
it to a permanent folder, open `chrome://extensions`, enable Developer mode, and
choose **Load unpacked** with the folder containing `manifest.json`. Refresh the
published CyberGuard website and sign in. No desktop agent or local backend is
needed for extension monitoring. The ZIP includes installation/update instructions.
It is a manual test installation, with no automatic updates.

`npm run build:extension` builds `extension/dist` and creates
`public/downloads/CyberGuard-Extension.zip` using only built assets and instructions.
Rebuild and commit the ZIP after extension source changes so website downloads
match the source. The archive is packaged using Node, on Mac or Windows.

The production extension uses the hosted backend. Account linking permits only
the exact published origin `https://cyberguard-omega-sable.vercel.app` and the two
local development origins on port 5173. A PR preview can serve the download but
cannot link extension accounts. Do not wildcard preview origins.

The extension checks websites using Google Web Risk, OpenPhish, and URL/page signals. Website Tracker shows saved visits, risk scores, and explanations, with search, filters, personal blocking, and history deletion. Scores indicate evidence strength, not a probability that a site is unsafe.

```bash
npm run build:extension
```

1. Open `chrome://extensions` and enable **Developer mode**.
2. Choose **Load unpacked** and select `extension/dist`.
3. Keep the backend running. Sign in to CyberGuard and open **Website Tracker** to connect history saving.

Use the popup to control monitoring, floating notifications, and personal website blocks. Organization rules show Warn, Block, or temporary-access status. Page checks do not collect entered values or raw page contents.

After extension changes, rebuild, reload the extension, and refresh website tabs. Restart the backend after backend changes. OpenPhish needs no API key; Google Web Risk uses `GOOGLE_WEB_RISK_API_KEY`.

### Cyber Assistant
The Cyber Assistant uses a local guided knowledge base for cybersecurity questions and can redirect you to app pages (Email Scanner, Website Tracker, and so on).

Open **Cyber Assistant** in the sidebar (`/cyber-assistant`). Try questions like “Where is the Email Scanner?” or “How do I spot phishing?” — answers include clickable links to the right CyberGuard page.

### CyberTech News

News collects BleepingComputer RSS articles every five minutes while the backend runs. Search, filter by topic, read summaries, and open original articles. Recent news retains collected articles for seven days after publication; signed-in users can keep private saved copies until they unsave them.

Supabase preserves the retained feed across restarts, and its scheduled cleanup removes expired articles without deleting saved copies or team notices. A new feed may cover less than a week. Source or storage failures are shown in the app.

## Troubleshooting

- **`Backend virtualenv not found`**: the virtual environment hasn't been created on this computer yet. Run the one-time setup above. A `.venv` copied from another OS won't work; create a fresh one on each machine.
- **`ModuleNotFoundError` when starting the backend**: the backend packages aren't installed in the virtual environment. Rerun the `pip install` step from the one-time setup.
- **Frontend shows a network or CORS error**: make sure the backend is running on port 8000 and `FRONTEND_ORIGIN` matches the URL in your browser.
- **Google says `redirect_uri_mismatch`**: the redirect URI in Google Cloud must match `GOOGLE_REDIRECT_URI` exactly.
- **Google says the app isn't verified or access is blocked**: add your account as a test user.
- **Port already in use**: stop the other process, or use a different `--port` and update `GOOGLE_REDIRECT_URI` / `VITE_API_BASE_URL` to match.

## Team Security

Create an organization from the team toolbar, invite verified accounts inside CyberGuard, and manage members. Each organization has its own admins and data; admins do not receive members’ complete browsing history or inbox access.

- **Website protection:** Admins publish Warn or Block rules for enrolled browser profiles. Members can continue past warnings or request review of a block.
- **Temporary access:** Admins can approve one member for 15 minutes, 1 hour, 4 hours, or 24 hours. Normal website use is allowed; personal blocks and other matching restrictions still apply. Expiry is handled locally, although Chrome can delay it during sleep. Early revocation requires synchronization.
- **Security inbox:** Members explicitly share selected findings. Admins respond with guidance or website actions and can archive handled findings without changing protection.
- **Team notices:** Admins share News articles with guidance or publish custom general announcements. Members acknowledge notices; admins can pin announcements and set expiration dates.
- **Presence:** Members explicitly accept required Active/Away and approximate device/OS sharing. Admins retain optional sharing. Presence covers CyberGuard activity only, with a two-second Away grace period.
- **Organization lifecycle:** Owners can archive, restore, or delete a team. Archive preserves read-only records but revokes browser connections and temporary approvals; members reconnect after restoration.

Protection applies only to connected browser profiles and remains after CyberGuard sign-out. Offline browsers keep cached restrictions until they successfully sync. Personal blocks remain separate.

Use the team’s configured Supabase project for Team Security and persistent News. A separate project needs the organization/news database setup and scheduled cleanup; obtain that setup from the team. Keep `SUPABASE_SERVICE_ROLE_KEY` in the backend environment only.

### Warning override monitoring

When a member continues past an organization warning, CyberGuard records the member, domain, warning reason, and time. Full URLs and page contents stay local. Events are retried while the browser enrollment is active and appear in Live Activity for admin review.

### Shared member reports

Members must accept the sharing disclosure before admins can view their reports. Admins can view consenting members' website history, email summaries, security and device activity, and read news activity from Reports. Sensitive data such as email bodies, passwords, and typed content is not shared.
