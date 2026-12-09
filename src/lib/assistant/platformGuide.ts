/**
 * CyberGuard in-app features the assistant can explain and deep-link to.
 * Keep paths in sync with App.tsx routes.
 */
export type PlatformFeature = {
  id: string;
  name: string;
  path: string;
  summary: string;
  howTo: string;
  keywords: string[];
  /** Sub-tools stay searchable but are grouped under their page in the catalog. */
  listed?: boolean;
};

export const PLATFORM_FEATURES: PlatformFeature[] = [
  {
    id: "dashboard",
    name: "Dashboard",
    path: "/dashboard",
    summary:
      "Your CyberGuard home screen with an overview of tools and quick actions.",
    howTo: `Open Dashboard in the left sidebar, or go to [Dashboard](/dashboard).

When you are signed in, the page shows today's counts for websites tracked, emails scanned, security checks, and threats found, plus recent activity and shortcuts to Website Tracker, Email Scanner, Security Checker, and Cyber Assistant.

When you are signed out, the same page lists the tools and asks you to log in before saving activity.`,
    keywords: [
      "dashboard",
      "home",
      "home screen",
      "overview",
      "main page",
      "where do i start",
      "getting started",
      "today's activity",
      "recent activity",
    ],
  },
  {
    id: "website-tracker",
    name: "Website Tracker",
    path: "/website-tracker",
    summary:
      "Review websites you have visited with risk scores (Safe, Suspicious, High Risk).",
    howTo: `Open Website Tracker in the left sidebar, or go to [Website Tracker](/website-tracker). Sign in to see saved history.

The CyberGuard browser extension records the sites you visit. The page shows Tracking Active, Tracking Paused, or Extension not connected. Counts cover No Known Threat, Suspicious, High Risk, and Unable to Verify.

You can search domains, filter by date (Today, Last 7 days, Last 30 days, All time), and sort by domain, risk score, risk level, or time visited. Each row can show why it was rated, Block or Unblock that site in this browser, share the finding with your team, or delete that visit. Delete all history clears the saved list.

Blocking needs the extension connected. A block includes subdomains.`,
    keywords: [
      "website tracker",
      "track websites",
      "visited sites",
      "site history",
      "domain risk",
      "website risk",
      "check a website",
      "is this site",
      "url checker",
      "browsing history",
      "visited websites",
      "tracking active",
      "tracking paused",
      "website history",
    ],
  },
  {
    id: "email-scanner",
    name: "Email Scanner",
    path: "/email-scanner",
    summary:
      "Scan emails for phishing risk. Paste emails manually or connect Gmail (read-only) and analyze selected messages.",
    howTo: `Open Email Scanner in the left sidebar, or go to [Email Scanner](/email-scanner).

You can check up to 50 emails at once.
1. Paste emails manually. Add the sender, subject, body, and links, then analyze.
2. Connect Gmail. Log in to CyberGuard first, then sign in with Google and pick up to 50 inbox messages. After a scan you can move messages to Spam or Trash. CyberGuard does not send mail.

Results label each message Safe, Suspicious, Phishing, or Couldn't scan, and highlight suspicious words. This scans a message. To check only an email address, use Email Address Checker inside Security Checker.`,
    keywords: [
      "email scanner",
      "scan email",
      "scan emails",
      "analyze email",
      "gmail",
      "connect gmail",
      "phishing scan",
      "paste email",
      "scan an email",
      "scan this email",
      "inbox scan",
      "email risk",
      "disconnect gmail",
      "move to spam",
      "move to trash",
    ],
  },
  {
    id: "security-checker",
    name: "Security Checker",
    path: "/security-checker",
    summary:
      "Check a file, a password’s strength, a phone number, or an email address before you trust it.",
    howTo: `Open Security Checker in the left sidebar, or go to [Security Checker](/security-checker).

On that page, choose one tool:
1. File Checker — analyze a file (from your device or a Gmail attachment).
2. Password Checker — check password strength. The password is not sent or saved.
3. Phone Number Checker — check an unfamiliar phone number.
4. Email Address Checker — check an unfamiliar email address. This is separate from Email Scanner, which scans a whole message.`,
    keywords: [
      "security checker",
      "security check",
      "check security",
      "safety check",
    ],
  },
  {
    id: "password-checker",
    name: "Password Checker",
    path: "/security-checker?checker=password",
    summary:
      "Checks how strong a password is. It lives inside Security Checker, not as its own sidebar item.",
    howTo: `The Password Checker is inside Security Checker. It is not a separate sidebar item.

1. Open [Security Checker](/security-checker) in the left sidebar.
2. Click Password Checker.

Or open it directly: [Password Checker](/security-checker?checker=password).

Type a password to see a strength rating from Very Weak to Strong, plus suggestions. CyberGuard does not send or save the password you type. To change the password on your CyberGuard account, use Settings instead.`,
    keywords: [
      "password checker",
      "passwordcheckers",
      "password strength",
      "password strength checker",
      "check password",
      "check my password",
      "check a password",
      "check your password",
      "test my password",
      "test a password",
      "analyze password",
      "password meter",
      "how strong is my password",
      "is my password strong",
      "weak password check",
      "pw checker",
      "passwordchecker",
    ],
    listed: false,
  },
  {
    id: "file-checker",
    name: "File Checker",
    path: "/security-checker?checker=file",
    summary:
      "Analyzes a file for threats. It lives inside Security Checker.",
    howTo: `The File Checker is inside Security Checker.

1. Open [Security Checker](/security-checker) in the left sidebar.
2. Click File Checker (it is the first tool on that page).

Or open it directly: [File Checker](/security-checker?checker=file).

Choose a file from your device, or connect Gmail and scan an attachment. Files must be 25 MB or smaller.`,
    keywords: [
      "file checker",
      "check a file",
      "check this file",
      "scan a file",
      "scan file",
      "analyze a file",
      "file scan",
      "attachment scan",
      "gmail attachment",
      "malware file",
      "suspicious file",
    ],
    listed: false,
  },
  {
    id: "phone-checker",
    name: "Phone Number Checker",
    path: "/security-checker?checker=phone",
    summary:
      "Checks an unfamiliar phone number. It lives inside Security Checker.",
    howTo: `The Phone Number Checker is inside Security Checker.

1. Open [Security Checker](/security-checker) in the left sidebar.
2. Click Phone Number Checker.

Or open it directly: [Phone Number Checker](/security-checker?checker=phone).

Pick a country, enter the number, and run the check.`,
    keywords: [
      "phone checker",
      "phone number checker",
      "check a phone",
      "check phone number",
      "check a phone number",
      "phone number",
      "unknown number",
      "unfamiliar number",
      "who called",
      "spam number",
    ],
    listed: false,
  },
  {
    id: "email-address-checker",
    name: "Email Address Checker",
    path: "/security-checker?checker=email",
    summary:
      "Checks an unfamiliar email address. It lives inside Security Checker, separate from Email Scanner.",
    howTo: `The Email Address Checker is inside Security Checker. Use it to check an address, not a full email message.

1. Open [Security Checker](/security-checker) in the left sidebar.
2. Click Email Address Checker.

Or open it directly: [Email Address Checker](/security-checker?checker=email).

To scan a message for phishing (sender, subject, and body), use [Email Scanner](/email-scanner) instead.`,
    keywords: [
      "email address checker",
      "email checker",
      "check an email address",
      "check email address",
      "check this address",
      "unfamiliar email",
      "unknown sender address",
      "validate email",
      "email address",
    ],
    listed: false,
  },
  {
    id: "team-security",
    name: "Team Security",
    path: "/organization",
    summary:
      "Create or join an organization, invite members, and manage team protection.",
    howTo: `Open Team Security in the left sidebar, or go to [Team Security](/organization). You must be signed in.

To create a team:
1. Open Team Security.
2. Click Create organization.
3. Enter a name and confirm.

You can also accept invitations on this page. Settings cannot create a team.

After you join, the tabs are Live activity, Protection, Team notices, Security inbox (called My findings for members), Members (admins), and Settings. Protection is where the browser extension connects for shared website blocks. Team settings can archive the organization, and the owner can delete it. Members can leave.`,
    keywords: [
      "team security",
      "team",
      "teams",
      "organization",
      "create organization",
      "create a team",
      "create team",
      "make a team",
      "new organization",
      "join organization",
      "join team",
      "org",
      "presence agreement",
      "live activity",
      "team notices",
      "security inbox",
      "my findings",
      "archive organization",
      "leave organization",
      "delete organization",
    ],
  },
  {
    id: "device-scanner",
    name: "Device Scanner",
    path: "/device-scanner",
    summary:
      "Checks antivirus, firewall, and threat status on this computer (sign-in required).",
    howTo: `Open Device Scanner in the left sidebar, or go to [Device Scanner](/device-scanner). Sign in first if asked.

Click Check Device Security. The page then shows Antivirus, Firewall, and Threats cards. Open a card for the details.`,
    keywords: [
      "device scanner",
      "scan device",
      "scan my device",
      "scan the device",
      "scan this device",
      "scan a device",
      "device scan",
      "local scan",
      "computer scan",
      "scan my computer",
      "scan this computer",
      "check device",
      "check my device",
      "antivirus",
      "firewall",
      "malware scan",
      "threat detection",
      "virus scan",
    ],
  },
  {
    id: "system-guardian",
    name: "System Guardian",
    path: "/system-guardian",
    summary:
      "Live CPU, memory, disk, GPU, processes, and network activity on this computer (sign-in required).",
    howTo: `Open System Guardian in the left sidebar, or go to [System Guardian](/system-guardian). Sign in first if asked.

The page shows performance (CPU, memory, disk, GPU), application relationships, a security event timeline, network activity, and background processes.`,
    keywords: [
      "system guardian",
      "guardian",
      "process monitor",
      "system monitor",
      "security timeline",
      "cpu usage",
      "memory usage",
      "gpu usage",
      "disk storage",
      "background processes",
      "network activity",
      "process security",
      "running processes",
    ],
  },
  {
    id: "cyber-assistant",
    name: "Cyber Assistant",
    path: "/cyber-assistant",
    summary:
      "Ask cybersecurity questions and get guidance, including where to find tools in CyberGuard.",
    howTo:
      "Open Cyber Assistant in the left sidebar for the full chat page. On other pages, the round button at the bottom-right opens a smaller chat. That small chat is hidden while the Cyber Assistant page is open.",
    keywords: [
      "cyber assistant",
      "assistant",
      "chatbot",
      "ask a question",
      "help center",
      "what can you do",
      "what do you do",
    ],
  },
  {
    id: "news",
    name: "News",
    path: "/news",
    summary: "Read cybersecurity news curated for CyberGuard.",
    howTo:
      "Open News in the left sidebar, or go to [News](/news). The page is titled CyberTech News. Use Refresh to check for newer articles. Reading an article is counted in Reports under News articles viewed.",
    keywords: [
      "news",
      "cyber news",
      "security news",
      "headlines",
      "cybertech news",
      "refresh news",
    ],
  },
  {
    id: "reports",
    name: "Reports",
    path: "/reports",
    summary:
      "View CyberGuard security activity summaries and compare two time periods.",
    howTo: `Open Reports in the left sidebar, or go to [Reports](/reports). Sign in to see your saved activity.

The period menu filters by Today, Yesterday, Last 7 days, Last 30 days, All time, or a custom range. Categories are websites tracked, emails scanned, files scanned, passwords checked, phone numbers checked, email addresses checked, device scans, and news articles viewed. Search the activity list or filter it by category.

Print, CSV, and JSON export the current view. Click Compare to see whether security improved, declined, or held steady between two periods.`,
    keywords: [
      "reports",
      "report",
      "scan history",
      "results history",
      "past scans",
      "scan results",
      "my scans",
      "activity history",
      "passwords checked",
      "files scanned",
      "security reports",
    ],
  },
  {
    id: "settings",
    name: "Settings",
    path: "/settings",
    summary:
      "Manage your profile, account details, and alert notification preferences. Settings does not create teams.",
    howTo:
      "Open Settings in the left sidebar, or go to [Settings](/settings). This page has your profile, profile picture, email, account password, security alerts, and delete account. To create or join a team, use [Team Security](/organization).",
    keywords: [
      "settings",
      "preferences",
      "account settings",
      "profile",
      "change settings",
      "configuration",
      "username",
      "account information",
    ],
  },
  {
    id: "account-password",
    name: "Account password",
    path: "/settings",
    summary:
      "Change the password you use to sign in to CyberGuard. This is the Password section in Settings, not the Password Checker.",
    howTo: `To change the password on your CyberGuard account:

1. Open [Settings](/settings) in the left sidebar. Sign in if asked.
2. Go to the Password section.
3. Enter your current password, a new password, and confirm it.

The Password Checker only rates strength and does not change your login. If you forgot the current password, open Login and click Forgot password?`,
    keywords: [
      "change password",
      "change my password",
      "update password",
      "update my password",
      "account password",
      "new account password",
    ],
    listed: false,
  },
  {
    id: "compare-reports",
    name: "Compare reports",
    path: "/reports",
    summary:
      "Compares two time periods on the Reports page and says whether security improved, declined, or held steady.",
    howTo: `Comparing reports happens on the Reports page. Sign in first.

1. Open [Reports](/reports) in the left sidebar.
2. Click Compare.
3. Pick a preset: Today vs yesterday, Last 7 days vs prior 7, Last 30 days vs prior 30, or Custom ranges.
4. Read Security change. It says Security improved, Security declined, Security held steady, or Not enough activity to compare.

Click Exit compare to go back to the normal report. The period menu (Today, Last 7 days, and so on) only filters one period. Compare is the button that checks two periods.`,
    keywords: [
      "compare reports",
      "compare report",
      "compare my reports",
      "compare scans",
      "security improved",
      "security declined",
      "security held steady",
      "did security improve",
      "two time periods",
      "prior 30",
      "vs prior",
    ],
    listed: false,
  },
  {
    id: "member-reports",
    name: "Team member reports",
    path: "/organization",
    summary:
      "Admins open a teammate's security report from Team Security, Live activity.",
    howTo: `A teammate's report is opened from Team Security, not from your own Reports page. You must be an admin of that organization.

1. Open [Team Security](/organization) and sign in.
2. Choose the organization.
3. Open the Live activity tab.
4. Next to that member, click View activity.

That opens their report. The title says Member security reports. Members cannot open another person's report. Everyone sees only their own activity on [Reports](/reports).`,
    keywords: [
      "team member report",
      "member report",
      "member's report",
      "teammate report",
      "report of a team member",
      "check a report of a team member",
      "view activity",
      "member security reports",
      "teammate's report",
    ],
    listed: false,
  },
  {
    id: "export-reports",
    name: "Export reports",
    path: "/reports",
    summary: "Print the current report or download it as CSV or JSON.",
    howTo: `On [Reports](/reports), use the buttons next to Compare:

1. Print opens the browser print dialog.
2. CSV downloads a spreadsheet of the current view.
3. JSON downloads the same view as a data file.

Sign in first. Choose the period or turn on Compare before exporting if you want that view.`,
    keywords: [
      "export report",
      "export reports",
      "export a report",
      "export my report",
      "download report",
      "download a report",
      "download my report",
      "print report",
      "print reports",
      "print a report",
      "print my report",
      "csv",
      "json export",
      "download csv",
    ],
    listed: false,
  },
  {
    id: "block-website",
    name: "Block a website",
    path: "/website-tracker",
    summary:
      "Blocks a visited site in this browser, including its subdomains, from Website Tracker.",
    howTo: `Blocking is on Website Tracker, and it needs the CyberGuard browser extension connected.

1. Open [Website Tracker](/website-tracker).
2. Find the site in the list.
3. Click Block on that row. The button changes to Unblock, and the status says Blocked.

If the button says Unavailable or Extension not connected, reload the extension and refresh this page. A block applies in this browser and includes subdomains. Team-wide blocks are managed in Team Security under Protection.`,
    keywords: [
      "block a website",
      "block website",
      "block a site",
      "block this site",
      "unblock a website",
      "unblock",
      "blocking",
      "blocked site",
    ],
    listed: false,
  },
  {
    id: "browser-extension",
    name: "Browser extension",
    path: "/website-tracker",
    summary:
      "The CyberGuard Website Monitor extension records visited sites and applies website blocks.",
    howTo: `Website Tracker and team protection both use the CyberGuard browser extension.

1. Install or reload CyberGuard from chrome://extensions in Chrome or Edge.
2. Open [Website Tracker](/website-tracker) and refresh. The status should say Tracking Active when it is connected.
3. For a team, open [Team Security](/organization), then Protection, and connect this browser. Admins can manage the team without connecting their own extension.

If the page says Extension not connected, reload the extension and refresh CyberGuard. Blocking controls stay unavailable until it connects.`,
    keywords: [
      "browser extension",
      "extension",
      "cyberguard extension",
      "website monitor",
      "chrome extension",
      "install extension",
      "extension not connected",
      "tracking active",
      "connect extension",
    ],
    listed: false,
  },
  {
    id: "share-finding",
    name: "Share a finding",
    path: "/website-tracker",
    summary:
      "Sends a website finding to your organization's admins from Website Tracker.",
    howTo: `You share a finding from a website row, and you must be signed in and in a team.

1. Open [Website Tracker](/website-tracker).
2. On the site's row, use Share finding.
3. Tell your admin why you are concerned. Do not include passwords or private information.

Admins see shared findings in Team Security under Security inbox. Members see their own under My findings.`,
    keywords: [
      "share a finding",
      "share finding",
      "share this finding",
      "report a website",
      "tell my admin",
      "security inbox",
    ],
    listed: false,
  },
  {
    id: "delete-history",
    name: "Delete website history",
    path: "/website-tracker",
    summary: "Deletes one visit or all saved website history.",
    howTo: `Website history is deleted on [Website Tracker](/website-tracker). Sign in first.

1. Delete one site with the delete control on its row.
2. Delete all history uses the Delete all history button. CyberGuard asks you to confirm, and this cannot be undone.`,
    keywords: [
      "delete history",
      "delete website history",
      "delete all history",
      "clear history",
      "clear browsing history",
      "remove a website",
    ],
    listed: false,
  },
  {
    id: "invite-member",
    name: "Invite a member",
    path: "/organization",
    summary:
      "Invites someone to your organization by email. They accept it on Team Security.",
    howTo: `Inviting is done in Team Security by an admin, and you must be signed in.

1. Open [Team Security](/organization).
2. Open the Members tab.
3. Enter the person's email and send the invitation.

They sign in with that same email, open Team Security, and click Join organization. They also accept the presence agreement. Settings cannot invite people.`,
    keywords: [
      "invite members",
      "invite teammate",
      "invite someone",
      "add a member",
      "add member",
      "invitation",
      "join organization",
    ],
    listed: false,
  },
  {
    id: "team-protection",
    name: "Team protection",
    path: "/organization",
    summary:
      "Connects this browser so the team can share website blocks.",
    howTo: `Team website protection is the Protection tab in Team Security.

1. Open [Team Security](/organization) and sign in.
2. Open Protection.
3. Install or reload the CyberGuard extension, refresh the page, and connect this browser.

Shared blocks apply in desktop Chrome or Edge. The status can say Extension not detected, Connected to another team, or Connected with another account. Admins can disconnect a browser from this page.`,
    keywords: [
      "team protection",
      "website protection",
      "shared blocks",
      "connect this browser",
      "protection tab",
      "my protection",
    ],
    listed: false,
  },
  {
    id: "security-alerts",
    name: "Security alerts",
    path: "/settings",
    summary:
      "Turns alerts on or off when a scan finds a high-risk website, phishing email, or dangerous file.",
    howTo: `Security alerts are a switch in Settings. Sign in first.

1. Open [Settings](/settings).
2. Find Security alerts.
3. Turn them on or off.

On means risky scan results create alerts. Off means scans still run, but no new alerts are created. Turning them off does not delete alerts you already have.`,
    keywords: [
      "security alerts",
      "alert settings",
      "notifications",
      "turn off alerts",
      "turn on alerts",
      "desktop notification",
    ],
    listed: false,
  },
  {
    id: "change-email",
    name: "Change email",
    path: "/settings",
    summary: "Changes the email on your CyberGuard account after you confirm the new address.",
    howTo: `The account email is changed in Settings.

1. Open [Settings](/settings) and sign in.
2. Find Email address.
3. Enter the new address and confirm it from the message CyberGuard sends. The new address does not take effect until you confirm it.`,
    keywords: [
      "change email",
      "change my email",
      "update email",
      "new email address",
      "account email",
    ],
    listed: false,
  },
  {
    id: "delete-account",
    name: "Delete account",
    path: "/settings",
    summary: "Deletes your CyberGuard account from Settings.",
    howTo: `Account deletion is at the bottom of Settings.

1. Open [Settings](/settings) and sign in.
2. Find Delete account.
3. Confirm with your password.

This is separate from leaving a team. Leaving a team is in Team Security settings.`,
    keywords: [
      "delete account",
      "delete my account",
      "close my account",
      "remove my account",
    ],
    listed: false,
  },
  {
    id: "profile-picture",
    name: "Profile picture",
    path: "/settings",
    summary: "Sets the photo shown next to your name. PNG, JPEG, or WebP, up to 2 MB.",
    howTo: `Your photo is set in Settings.

1. Open [Settings](/settings) and sign in.
2. Find Profile picture.
3. Choose a PNG, JPEG, or WebP image up to 2 MB.

The sidebar shows this photo when you are signed in. Your name and username are in the Profile section on the same page.`,
    keywords: [
      "profile picture",
      "profile photo",
      "avatar",
      "change my name",
      "change username",
    ],
    listed: false,
  },
  {
    id: "auth",
    name: "Login / Sign up",
    path: "/dashboard",
    summary:
      "Create an account or sign in with the Login and Sign Up buttons at the top of the left sidebar.",
    howTo: `Use the Login or Sign Up buttons at the top of the left sidebar (above the navigation).

Forgot your account password? On the Login window, click Forgot password? and enter your email. Open the reset link, then choose a new password.

After you sign in, the sidebar shows your name and a Log Out button. To change a password you already know, open [Settings](/settings) and use the Password section.`,
    keywords: [
      "login",
      "log in",
      "sign in",
      "signin",
      "sign up",
      "signup",
      "register",
      "create account",
      "logout",
      "log out",
      "account",
      "password reset",
      "forgot password",
      "forgot my password",
      "reset password",
      "reset my password",
    ],
  },
];

/** Topic id → related CyberGuard tools to suggest after a security answer. */
export const TOPIC_TOOL_LINKS: Record<string, string[]> = {
  phishing: ["email-scanner", "cyber-assistant"],
  smishing: ["email-scanner", "cyber-assistant"],
  vishing: ["cyber-assistant"],
  passwords: ["password-checker", "settings"],
  "password-manager": ["password-checker", "settings"],
  "2fa": ["settings", "security-checker"],
  links: ["website-tracker"],
  websites: ["website-tracker"],
  malware: ["security-checker", "website-tracker"],
  ransomware: ["security-checker", "reports"],
  attachments: ["email-scanner", "security-checker"],
  incident: ["email-scanner", "security-checker", "reports"],
  "data-breach": ["settings", "security-checker"],
  "identity-theft": ["reports", "settings"],
  wifi: ["security-checker"],
  vpn: ["security-checker"],
  updates: ["security-checker"],
  backups: ["security-checker"],
  "social-engineering": ["email-scanner", "cyber-assistant"],
  "romance-scam": ["cyber-assistant", "reports"],
  "gift-card-scam": ["cyber-assistant"],
  "qr-codes": ["website-tracker", "security-checker"],
  "social-media": ["security-checker", "settings"],
  privacy: ["settings", "security-checker"],
  browsing: ["website-tracker", "security-checker"],
  "device-security": ["security-checker", "settings"],
  "home-network": ["security-checker"],
  "kids-safety": ["cyber-assistant", "settings"],
  "work-security": ["team-security", "email-scanner", "security-checker"],
  "cookies-sessions": ["settings", "security-checker"],
  "cyberguard-tools": [
    "dashboard",
    "team-security",
    "email-scanner",
    "website-tracker",
    "security-checker",
  ],
};

export function featureById(id: string): PlatformFeature | undefined {
  return PLATFORM_FEATURES.find((feature) => feature.id === id);
}

export function formatFeatureRedirect(feature: PlatformFeature): string {
  return `${feature.name} — ${feature.summary}

${feature.howTo}`;
}

export function formatToolLinks(featureIds: string[]): string {
  const features = featureIds
    .map((id) => featureById(id))
    .filter((feature): feature is PlatformFeature => Boolean(feature));

  if (features.length === 0) {
    return "";
  }

  const lines = features.map(
    (feature) =>
      `${features.indexOf(feature) + 1}. [${feature.name}](${feature.path}) — ${feature.summary}`,
  );

  return `\n\nIn CyberGuard\n${lines.join("\n")}`;
}

export function platformCatalogReply(options?: { unmatched?: boolean }): string {
  const lines = PLATFORM_FEATURES.filter(
    (feature) => feature.id !== "auth" && feature.listed !== false,
  ).map(
    (feature, index) =>
      `${index + 1}. [${feature.name}](${feature.path}) — ${feature.summary}`,
  );

  const intro = options?.unmatched
    ? "I can help with any CyberGuard page or tool. I don't see that exact name, so here is the full map:"
    : "Here is what you can open in CyberGuard right now:";

  return `${intro}

${lines.join("\n")}

Login / Sign up — use the buttons at the top of the left sidebar. Forgot password is on the Login window.

Password Checker, File Checker, Phone Number Checker, and Email Address Checker are buttons on Security Checker, not separate sidebar items.

Tell me what you want to do (for example “where is the password checker” or “scan an email”) and I will point you to the right place.`;
}
