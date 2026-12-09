import { KNOWLEDGE_TOPICS } from "./knowledgeBase";
import { PLATFORM_FEATURES } from "./platformGuide";

function normalize(text: string): string {
  return text
    .toLowerCase()
    .replace(/[’‘]/g, "'")
    .replace(/[“”]/g, '"')
    .replace(/-/g, " ")
    .replace(/[^a-z0-9@./+'\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function includesKeyword(text: string, keyword: string): boolean {
  const needle = keyword.toLowerCase().trim();
  if (!needle) {
    return false;
  }
  if (needle.includes(" ")) {
    return text.includes(needle);
  }
  const pattern = new RegExp(
    `(^|[^a-z0-9])${needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}([^a-z0-9]|$)`,
  );
  return pattern.test(text);
}

const PRODUCT_TERMS = [
  "cyberguard",
  "this app",
  "the app",
  "in the app",
  "on the platform",
  "sidebar",
  "team security",
  "organization",
  "create a team",
  "create team",
  "create an organization",
  "create organization",
  "invite member",
  "invite teammate",
  "join organization",
  "join team",
  "email scanner",
  "website tracker",
  "security checker",
  "device scanner",
  "system guardian",
  "cyber assistant",
  "settings",
  "dashboard",
  "reports",
  "news",
  "password checker",
  "file checker",
  "phone number checker",
  "email address checker",
  "this program",
  "the program",
];

const NAV_INTENTS = [
  "where is",
  "where can i",
  "where do i",
  "how do i open",
  "how do i find",
  "how do i use",
  "how do i create",
  "how do i join",
  "how do i invite",
  "how to open",
  "how to find",
  "how to use",
  "how to create",
  "how to join",
  "take me to",
  "go to",
  "open the",
  "find the",
  "show me",
  "where's",
  "wheres",
];

/** True when the user is asking about CyberGuard itself, not general cyber advice. */
export function isProductQuestion(userText: string): boolean {
  const text = normalize(userText);
  if (!text) {
    return false;
  }

  if (PRODUCT_TERMS.some((term) => text.includes(term))) {
    return true;
  }

  if (NAV_INTENTS.some((intent) => text.includes(intent))) {
    return true;
  }

  return PLATFORM_FEATURES.some(
    (feature) =>
      text.includes(feature.name.toLowerCase()) ||
      text.includes(feature.path.replace(/^\//, "").replace(/-/g, " ")),
  );
}

/**
 * Pull the most relevant local knowledge + CyberGuard page notes
 * so the generative model stays grounded.
 */
export function buildAssistantContext(userText: string): string {
  const text = normalize(userText);
  if (!text) {
    return "";
  }

  const productQuestion = isProductQuestion(text);
  const parts: string[] = [
    "Official CyberGuard pages. Answer from these steps only. Do not invent screens:\n\n" +
      PLATFORM_FEATURES.filter((feature) => feature.listed !== false)
        .map((feature) => `${feature.name} (${feature.path}): ${feature.summary}`)
        .join("\n"),
  ];

  const topics = KNOWLEDGE_TOPICS.map((topic) => {
    let score = 0;
    for (const keyword of topic.keywords) {
      if (includesKeyword(text, keyword)) {
        score += keyword.split(/\s+/).length >= 2 ? 3 : 1;
      }
    }
    return { topic, score };
  })
    .filter((entry) => entry.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, productQuestion ? 1 : 3);

  const features = PLATFORM_FEATURES.map((feature) => {
    let score = 0;
    for (const keyword of feature.keywords) {
      if (includesKeyword(text, keyword) || text.includes(keyword)) {
        score += keyword.split(/\s+/).length >= 2 ? 4 : 1;
      }
    }
    if (text.includes(feature.name.toLowerCase())) {
      score += 5;
    }
    // Never let Settings win over Team Security for team/org creation.
    if (
      feature.id === "settings" &&
      (text.includes("team") || text.includes("organization"))
    ) {
      score = 0;
    }
    if (
      feature.id === "team-security" &&
      (text.includes("team") || text.includes("organization"))
    ) {
      score += 8;
    }
    if (
      feature.id === "member-reports" &&
      text.includes("report") &&
      (text.includes("member") || text.includes("teammate"))
    ) {
      score += 12;
    }
    if (
      feature.id === "reports" &&
      text.includes("report") &&
      (text.includes("member") || text.includes("teammate"))
    ) {
      score = Math.min(score, 3);
    }
    return { feature, score };
  })
    .filter((entry) => entry.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, 3);

  if (!productQuestion && topics.length > 0) {
    parts.push(
      topics
        .map(
          (entry) =>
            `Topic: ${entry.topic.title}\n${entry.topic.reply.slice(0, 1200)}`,
        )
        .join("\n\n---\n\n"),
    );
  }

  if (features.length > 0) {
    parts.push(
      "Matched CyberGuard pages for this question:\n\n" +
        features
          .map(
            (entry) =>
              `Feature: ${entry.feature.name} (${entry.feature.path})\n${entry.feature.summary}\n${entry.feature.howTo}`,
          )
          .join("\n\n"),
    );
  }

  return parts.join("\n\n====\n\n").slice(0, 5500);
}
