import {
  KNOWLEDGE_TOPICS,
  OUT_OF_SCOPE_REPLY,
  TOPIC_CATALOG_FALLBACK,
  type KnowledgeTopic,
} from "./knowledgeBase";
import {
  PLATFORM_FEATURES,
  TOPIC_TOOL_LINKS,
  formatFeatureRedirect,
  formatToolLinks,
  platformCatalogReply,
  type PlatformFeature,
} from "./platformGuide";
import type { AssistantMessage, AssistantReplyProvider } from "./types";

type ScoredTopic = {
  topic: KnowledgeTopic;
  score: number;
};

type ScoredFeature = {
  feature: PlatformFeature;
  score: number;
  coverage: number;
  keywordScore: number;
};

/** Phrases that indicate the user wants attack/abuse help — refuse. */
const OFFENSIVE_PATTERNS = [
  /\bhow (do|can|to) (i|you) hack\b/,
  /\bhack (into|someone|an? account)\b/,
  /\bcrack (a |the )?password\b/,
  /\bsteal (passwords?|accounts?|data)\b/,
  /\bbypass (2fa|mfa|authentication|security|login)\b/,
  /\bmake (a )?virus\b/,
  /\bcreate (malware|ransomware)\b/,
  /\bdos attack\b/,
  /\bddos\b/,
  /\bsql injection\b/,
  /\bkeylogger\b/,
  /\bbrute ?force\b/,
];

const NAV_INTENTS = [
  "where is",
  "where can i",
  "where do i",
  "how do i open",
  "how do i find",
  "how do i use",
  "how do i log",
  "how do i sign",
  "how to use",
  "how to log",
  "how to sign",
  "take me to",
  "go to",
  "open the",
  "find the",
  "show me",
  "navigate",
  "in the app",
  "in cyberguard",
  "on the platform",
  "this platform",
  "this app",
  "can't find",
  "cannot find",
  "cant find",
  "looking for",
  "where's",
  "wheres",
  "which page",
  "which menu",
];

const RECOVERY_HINTS = [
  "what should i do",
  "accidentally",
  "i clicked",
  "i entered",
  "i gave my",
  "shared my password",
  "got scammed",
  "been hacked",
  "account taken over",
  "someone got into",
];

const QUERY_STOP = new Set([
  "the",
  "and",
  "for",
  "you",
  "your",
  "how",
  "can",
  "where",
  "wheres",
  "what",
  "when",
  "does",
  "this",
  "that",
  "with",
  "from",
  "into",
  "about",
  "have",
  "need",
  "want",
  "please",
  "open",
  "find",
  "show",
  "tell",
  "inside",
  "app",
  "page",
]);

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

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function sameWord(word: string, part: string): boolean {
  return word === part || word === `${part}s` || part === `${word}s`;
}

function phraseIn(text: string, keyword: string): boolean {
  const needle = keyword.toLowerCase().trim();
  if (!needle) {
    return false;
  }
  if (text.includes(needle)) {
    return true;
  }
  if (needle.endsWith("s") && needle.length > 3 && text.includes(needle.slice(0, -1))) {
    return true;
  }
  if (text.includes(`${needle}s`)) {
    return true;
  }

  // "scan my device" should match the keyword "scan device".
  const parts = needle.split(" ").filter((part) => part.length >= 3);
  if (parts.length < 2) {
    return false;
  }
  const words = text.split(" ");
  let index = 0;
  for (const part of parts) {
    const limit =
      index === 0 ? words.length : Math.min(words.length, index + 3);
    let found = -1;
    for (let i = index; i < limit; i += 1) {
      if (sameWord(words[i], part)) {
        found = i;
        break;
      }
    }
    if (found === -1) {
      return false;
    }
    index = found + 1;
  }
  return true;
}

function includesKeyword(text: string, keyword: string): boolean {
  const needle = keyword.toLowerCase().trim();
  if (!needle) {
    return false;
  }

  if (needle.includes(" ")) {
    return phraseIn(text, needle);
  }

  const variants = new Set([needle]);
  if (needle.endsWith("s") && needle.length > 3) {
    variants.add(needle.slice(0, -1));
  } else {
    variants.add(`${needle}s`);
  }

  for (const variant of variants) {
    const pattern = new RegExp(
      `(^|[^a-z0-9])${escapeRegex(variant)}([^a-z0-9]|$)`,
    );
    if (pattern.test(text)) {
      return true;
    }
  }

  return false;
}

function keywordWeight(keyword: string): number {
  const words = keyword.trim().split(/\s+/).length;
  const len = keyword.trim().length;

  if (words >= 3 || len >= 18) {
    return 5;
  }
  if (words === 2 || len >= 10) {
    return 3;
  }
  if (len >= 5) {
    return 2;
  }
  return 1;
}

function hasNavIntent(text: string): boolean {
  return NAV_INTENTS.some((intent) => text.includes(intent));
}

function editDistance(a: string, b: string): number {
  if (a === b) {
    return 0;
  }
  if (Math.abs(a.length - b.length) > 1) {
    return 2;
  }

  const cols = b.length + 1;
  let previous = Array.from({ length: cols }, (_, index) => index);

  for (let i = 1; i <= a.length; i += 1) {
    const current = [i];
    let rowMin = i;
    for (let j = 1; j < cols; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      const value = Math.min(
        previous[j] + 1,
        current[j - 1] + 1,
        previous[j - 1] + cost,
      );
      current.push(value);
      if (value < rowMin) {
        rowMin = value;
      }
    }
    if (rowMin > 1) {
      return 2;
    }
    previous = current;
  }

  return previous[cols - 1];
}

function sameToken(a: string, b: string): boolean {
  if (a === b) {
    return true;
  }
  if (a.length > 3 && b.length > 3 && (a === `${b}s` || b === `${a}s`)) {
    return true;
  }
  return (
    a.length >= 6 &&
    b.length >= 6 &&
    Math.abs(a.length - b.length) <= 1 &&
    editDistance(a, b) <= 1
  );
}

function tokensOf(value: string): string[] {
  return normalize(value)
    .split(" ")
    .filter((token) => token.length >= 3 && !QUERY_STOP.has(token));
}

function nameCoverage(text: string, name: string): number {
  const nameTokens = tokensOf(name);
  if (nameTokens.length === 0) {
    return 0;
  }
  const queryTokens = tokensOf(text);
  const hits = nameTokens.filter(
    (nameToken) =>
      queryTokens.some((queryToken) => sameToken(queryToken, nameToken)) ||
      includesKeyword(text, nameToken),
  ).length;
  return hits / nameTokens.length;
}

function scoreFeature(text: string, feature: PlatformFeature): ScoredFeature {
  let keywordScore = 0;
  let keywordHits = 0;

  for (const keyword of feature.keywords) {
    if (phraseIn(text, keyword) || includesKeyword(text, keyword)) {
      keywordScore += keywordWeight(keyword);
      keywordHits += 1;
    }
  }

  const coverage = nameCoverage(text, feature.name);
  let score = keywordScore;
  let hits = keywordHits;
  if (coverage === 1) {
    score += 8;
    hits += 1;
  } else if (coverage >= 0.67) {
    score += 5;
    hits += 1;
  } else if (coverage >= 0.5) {
    score += 2;
    hits += 1;
  }

  if (hits === 0) {
    return { feature, score: 0, coverage, keywordScore: 0 };
  }

  if (hits >= 2) {
    score += 2;
  }

  return { feature, score, coverage, keywordScore };
}

function rankFeatures(text: string): ScoredFeature[] {
  return PLATFORM_FEATURES.map((feature) => scoreFeature(text, feature))
    .filter((entry) => entry.score > 0)
    .sort(
      (a, b) =>
        b.score - a.score || a.feature.name.localeCompare(b.feature.name),
    );
}

function isSpecificMatch(entry: ScoredFeature): boolean {
  if (entry.coverage === 1 && entry.score >= 6) {
    return true;
  }
  if (entry.keywordScore >= 5) {
    return true;
  }
  return entry.score >= 8;
}

function scoreTopic(text: string, topic: KnowledgeTopic): number {
  let score = 0;
  let hits = 0;

  for (const keyword of topic.keywords) {
    if (includesKeyword(text, keyword)) {
      score += keywordWeight(keyword);
      hits += 1;
    }
  }

  let intentHits = 0;
  for (const boost of topic.intentBoosts ?? []) {
    if (includesKeyword(text, boost) || text.includes(boost)) {
      score += 2;
      intentHits += 1;
    }
  }

  const title = normalize(topic.title);
  let titleHits = 0;
  for (const part of title.split(" ")) {
    if (part.length >= 4 && includesKeyword(text, part)) {
      score += 1;
      titleHits += 1;
    }
  }

  if (hits === 0) {
    if (intentHits > 0 && titleHits > 0) {
      return score + 2;
    }
    return 0;
  }

  if (hits >= 2) {
    score += 2;
  }
  if (hits >= 3) {
    score += 2;
  }

  return score;
}

function rankTopics(text: string): ScoredTopic[] {
  return KNOWLEDGE_TOPICS.map((topic) => ({
    topic,
    score: scoreTopic(text, topic),
  }))
    .filter((entry) => entry.score > 0)
    .sort(
      (a, b) =>
        b.score - a.score || a.topic.title.localeCompare(b.topic.title),
    );
}

function relatedSuggestions(scored: ScoredTopic[], excludeId: string): string {
  const others = scored
    .filter((entry) => entry.topic.id !== excludeId)
    .slice(0, 2)
    .map((entry) => entry.topic.title);

  if (others.length === 0) {
    return "";
  }

  return `\n\n**Related topics you can ask about**\n${others
    .map((title) => `- ${title}`)
    .join("\n")}`;
}

function clarifyingReply(scored: ScoredTopic[]): string {
  const options = scored.slice(0, 4);
  const lines = options.map((entry) => `- ${entry.topic.title}`);

  return `I found a few topics that might match. Which do you want help with?

${lines.join("\n")}

Or rephrase your question with a bit more detail (for example: “How do I spot a phishing text?”).

You can also ask “where is Email Scanner?” and I will send you to the right CyberGuard page.`;
}

function isOffensiveRequest(text: string): boolean {
  return OFFENSIVE_PATTERNS.some((pattern) => pattern.test(text));
}

function applyRecoveryBias(text: string, ranked: ScoredTopic[]): ScoredTopic[] {
  const wantsRecovery = RECOVERY_HINTS.some((hint) =>
    includesKeyword(text, hint),
  );
  if (!wantsRecovery) {
    return ranked;
  }

  return ranked
    .map((entry) =>
      entry.topic.id === "incident"
        ? { ...entry, score: entry.score + 4 }
        : entry,
    )
    .sort(
      (a, b) =>
        b.score - a.score || a.topic.title.localeCompare(b.topic.title),
    );
}

const CATALOG_INTENTS = [
  "what can you",
  "what do you do",
  "what can cyberguard",
  "what is cyberguard",
  "what's cyberguard",
  "what features",
  "which features",
  "what tools",
  "which tools",
  "what pages",
  "which pages",
  "list the",
  "everything in",
  "help me with cyberguard",
];

function wantsPlatformHelp(text: string): boolean {
  return (
    hasNavIntent(text) ||
    text.includes("cyberguard") ||
    text.includes("this app") ||
    text.includes("the app") ||
    text.includes("this program") ||
    text.includes("the program") ||
    text.includes("this platform") ||
    text.includes("the platform") ||
    text.includes("sidebar") ||
    text.includes("menu") ||
    text.includes("feature") ||
    text.includes("tool")
  );
}

function wantsCatalog(text: string): boolean {
  if (CATALOG_INTENTS.some((intent) => text.includes(intent))) {
    return true;
  }
  if (!text.includes("cyberguard")) {
    return false;
  }
  return (
    text.includes("what can") ||
    text.includes("what does") ||
    text.includes("what is") ||
    text.includes("features") ||
    text.includes("tools") ||
    text.includes("pages")
  );
}

function featureChoices(ranked: ScoredFeature[]): string {
  return `I can send you to a few matching places in CyberGuard:

${ranked
  .slice(0, 4)
  .map(
    (entry) =>
      `- [${entry.feature.name}](${entry.feature.path}) — ${entry.feature.summary}`,
  )
  .join("\n")}

Which one do you need?`;
}

function answersAreClose(best: ScoredFeature, second: ScoredFeature): boolean {
  return (
    second.feature.id !== best.feature.id &&
    second.score >= best.score - 1 &&
    second.coverage >= 0.5 &&
    (best.coverage < 1 || second.coverage === 1)
  );
}

function hasTaskIntent(text: string): boolean {
  return (
    text.includes("how do i") ||
    text.includes("how can i") ||
    text.includes("how to") ||
    text.includes("can i") ||
    text.includes("how does") ||
    text.includes("what does the") ||
    text.includes("what is the") ||
    text.includes("where")
  );
}

function isLocationQuestion(text: string): boolean {
  return (
    text.includes("where") ||
    text.includes("find the") ||
    text.includes("find my") ||
    text.includes("take me") ||
    text.includes("go to") ||
    text.includes("which page") ||
    text.includes("which menu") ||
    text.includes("sidebar") ||
    text.includes("can't find") ||
    text.includes("cannot find") ||
    text.includes("cant find") ||
    text.includes("looking for") ||
    text.includes("navigate")
  );
}

function mentionsProduct(text: string): boolean {
  return (
    text.includes("cyberguard") ||
    text.includes("this app") ||
    text.includes("the app") ||
    text.includes("this program") ||
    text.includes("the program") ||
    text.includes("this platform") ||
    text.includes("the platform") ||
    text.includes("sidebar") ||
    text.includes("in the menu")
  );
}

/**
 * Grounded answer for questions about CyberGuard itself.
 * Returns null when the question is general cybersecurity advice.
 */
export function answerProductQuestion(userText: string): string | null {
  const text = normalize(userText);
  if (!text || isOffensiveRequest(text)) {
    return null;
  }

  const ranked = rankFeatures(text);
  const keywordLeader = ranked.find((entry) => entry.keywordScore >= 5);
  const best =
    keywordLeader &&
    ranked[0] &&
    keywordLeader.feature.id !== ranked[0].feature.id &&
    keywordLeader.keywordScore > ranked[0].keywordScore
      ? keywordLeader
      : ranked[0];
  const second = ranked.find((entry) => entry.feature.id !== best?.feature.id);
  const locating = isLocationQuestion(text) || mentionsProduct(text);
  const askingHow =
    hasTaskIntent(text) && Boolean(best && best.keywordScore >= 3);

  if (best && isSpecificMatch(best)) {
    if (
      second &&
      answersAreClose(best, second) &&
      second.keywordScore >= best.keywordScore
    ) {
      return featureChoices(
        [best, ...ranked.filter((entry) => entry.feature.id !== best.feature.id)],
      );
    }
    return formatFeatureRedirect(best.feature);
  }

  if (wantsCatalog(text)) {
    return platformCatalogReply();
  }

  if (
    best &&
    best.keywordScore >= 2 &&
    (!second || second.keywordScore + 1 < best.keywordScore) &&
    (locating || askingHow)
  ) {
    return formatFeatureRedirect(best.feature);
  }

  if (askingHow && best) {
    return formatFeatureRedirect(best.feature);
  }

  if (!locating) {
    return null;
  }

  const nameHits = ranked.filter((entry) => entry.coverage >= 0.5);
  if (nameHits.length >= 2 && nameHits[0].score - nameHits[1].score <= 2) {
    return featureChoices(nameHits);
  }
  if (nameHits.length === 1) {
    return formatFeatureRedirect(nameHits[0].feature);
  }

  if (best && best.keywordScore >= 2) {
    return formatFeatureRedirect(best.feature);
  }

  return platformCatalogReply({ unmatched: true });
}

function withToolRedirects(topicId: string, reply: string): string {
  const toolIds = TOPIC_TOOL_LINKS[topicId] ?? [];
  return `${reply}${formatToolLinks(toolIds)}`;
}

function matchReply(userText: string): string {
  const text = normalize(userText);
  if (!text) {
    return `${TOPIC_CATALOG_FALLBACK}\n\n${platformCatalogReply()}`;
  }

  if (isOffensiveRequest(text)) {
    return OUT_OF_SCOPE_REPLY;
  }

  const platformReply = answerProductQuestion(text);
  if (platformReply) {
    return platformReply;
  }

  const ranked = applyRecoveryBias(text, rankTopics(text));
  if (ranked.length === 0) {
    if (wantsPlatformHelp(text)) {
      return platformCatalogReply();
    }
    return `${TOPIC_CATALOG_FALLBACK}\n\n${platformCatalogReply()}`;
  }

  const best = ranked[0];
  const second = ranked[1];

  if (
    second &&
    best.score >= 4 &&
    second.score >= 4 &&
    best.score - second.score <= 1 &&
    best.topic.id !== second.topic.id
  ) {
    return clarifyingReply(ranked);
  }

  if (best.score < 1) {
    return `${TOPIC_CATALOG_FALLBACK}\n\n${platformCatalogReply()}`;
  }

  return withToolRedirects(
    best.topic.id,
    `${best.topic.reply}${relatedSuggestions(ranked, best.topic.id)}`,
  );
}

export const localGuidedProvider: AssistantReplyProvider = {
  async getReply(messages) {
    const lastUser = [...messages]
      .reverse()
      .find((m: AssistantMessage) => m.role === "user");

    const content = lastUser?.content ?? "";
    await new Promise((resolve) => setTimeout(resolve, 350));
    return matchReply(content);
  },
};

export { matchReply };
