import { generativeProvider } from "./generativeProvider";
import type { AssistantReplyProvider } from "./types";

export type {
  AssistantMessage,
  AssistantReplyProvider,
  AssistantRole,
} from "./types";
export { SUGGESTED_PROMPTS } from "./types";

/**
 * Generative Cyber Assistant (Groq) with a local guide fallback.
 */
export const assistantProvider: AssistantReplyProvider = generativeProvider;
