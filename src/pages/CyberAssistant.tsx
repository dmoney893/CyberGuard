import { useEffect, useRef, useState } from "react";
import type { FormEvent, KeyboardEvent, ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Bot, SendHorizontal } from "lucide-react";

import { assistantProvider, type AssistantMessage } from "../lib/assistant";
import { useProfile } from "../context/ProfileContext";

import "./CyberAssistant.css";

function createId() {
  return `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
}

function welcomeMessage(firstName?: string | null): AssistantMessage {
  const name = firstName?.trim();
  return {
    id: "welcome",
    role: "assistant",
    content: name
      ? `Hi ${name}, how can I help you?`
      : "Hi, how can I help you?",
  };
}

const LINK_PATTERN = /\[([^\]]+)\]\((\/[a-z0-9\-/?=#]*)\)/gi;

function renderInline(text: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  const pattern = new RegExp(LINK_PATTERN.source, "gi");

  while ((match = pattern.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    nodes.push(
      <Link
        key={`${match.index}-${match[2]}`}
        className="assistant-inline-link"
        to={match[2]}
      >
        {match[1]}
      </Link>,
    );
    lastIndex = match.index + match[0].length;
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }

  return nodes.length > 0 ? nodes : [text];
}

function plainText(content: string): string {
  return content
    .replace(/\*\*(.+?)\*\*/g, "$1")
    .replace(/__(.+?)__/g, "$1")
    .replace(/(?<!\w)\*(?!\s)(.+?)(?<!\s)\*(?!\w)/g, "$1")
    .replace(/\*\*/g, "")
    .replace(/^#{1,6}\s*/gm, "")
    .replace(/^[\-*•]\s+/gm, "")
    .trim();
}

function formatReply(content: string) {
  return plainText(content)
    .split("\n")
    .map((line, index) => {
      const trimmed = line.trim();
      if (!trimmed) {
        return <br key={index} />;
      }

      if (/^\d+\.\s/.test(trimmed)) {
        return (
          <p key={index} className="assistant-msg-step">
            {renderInline(trimmed)}
          </p>
        );
      }

      return <p key={index}>{renderInline(trimmed)}</p>;
    });
}

function CyberAssistant() {
  const { profile } = useProfile();
  const firstName = profile?.first_name?.trim() || null;
  const [searchParams, setSearchParams] = useSearchParams();
  const [messages, setMessages] = useState<AssistantMessage[]>(() => [
    welcomeMessage(null),
  ]);
  const [input, setInput] = useState("");
  const [isReplying, setIsReplying] = useState(false);
  const threadRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const messagesRef = useRef(messages);
  const isReplyingRef = useRef(isReplying);
  const askedQuestion = useRef<string | null>(null);

  useEffect(() => {
    setMessages((prev) => {
      if (prev[0]?.id !== "welcome") {
        return prev;
      }
      const nextWelcome = welcomeMessage(firstName);
      if (prev[0].content === nextWelcome.content) {
        return prev;
      }
      return [nextWelcome, ...prev.slice(1)];
    });
  }, [firstName]);

  useEffect(() => {
    messagesRef.current = messages;
    isReplyingRef.current = isReplying;
  }, [messages, isReplying]);

  useEffect(() => {
    const el = threadRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [messages, isReplying]);

  useEffect(() => {
    const timer = window.setTimeout(() => inputRef.current?.focus(), 80);
    return () => window.clearTimeout(timer);
  }, []);

  async function sendMessage(rawText: string) {
    const text = rawText.trim();
    if (!text || isReplyingRef.current) {
      return;
    }

    const userMessage: AssistantMessage = {
      id: createId(),
      role: "user",
      content: text,
    };

    const nextMessages = [...messagesRef.current, userMessage];
    setMessages(nextMessages);
    setInput("");
    setIsReplying(true);
    isReplyingRef.current = true;

    try {
      const reply = await assistantProvider.getReply(nextMessages);
      setMessages((prev) => [
        ...prev,
        {
          id: createId(),
          role: "assistant",
          content: reply,
        },
      ]);
    } catch {
      setMessages((prev) => [
        ...prev,
        {
          id: createId(),
          role: "assistant",
          content:
            "Something went wrong while getting a reply. Please try again.",
        },
      ]);
    } finally {
      setIsReplying(false);
      isReplyingRef.current = false;
    }
  }

  useEffect(() => {
    const question = searchParams.get("q")?.trim();
    if (!question || askedQuestion.current === question) {
      return;
    }
    askedQuestion.current = question;
    const next = new URLSearchParams(searchParams);
    next.delete("q");
    setSearchParams(next, { replace: true });
    void sendMessage(question);
    // The question is read once from the URL when the page opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams, setSearchParams]);

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    void sendMessage(input);
  }

  function onKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      void sendMessage(input);
    }
  }

  return (
    <div className="cyber-assistant">
      <header className="assistant-header">
        <div className="assistant-header-title">
          <div className="assistant-icon">
            <Bot size={22} />
          </div>
          <div>
            <h1>Cyber Assistant</h1>
            <p>Ask a security question or where to find a CyberGuard tool.</p>
          </div>
        </div>
      </header>

      <section className="assistant-panel" aria-label="Cyber Assistant chat">
        <div className="assistant-thread" ref={threadRef}>
          {messages.map((message) => (
            <div
              key={message.id}
              className={`assistant-bubble assistant-bubble-${message.role}`}
            >
              {message.role === "assistant" ? (
                <div>{formatReply(message.content)}</div>
              ) : (
                <p>{message.content}</p>
              )}
            </div>
          ))}

          {isReplying && (
            <div className="assistant-bubble assistant-bubble-assistant">
              <div className="assistant-typing" aria-label="Assistant is typing">
                <span />
                <span />
                <span />
              </div>
            </div>
          )}
        </div>

        <form className="assistant-composer" onSubmit={onSubmit}>
          <textarea
            ref={inputRef}
            value={input}
            onChange={(event) => setInput(event.target.value)}
            onKeyDown={onKeyDown}
            placeholder="Ask a security question…"
            rows={2}
            disabled={isReplying}
            aria-label="Message to Cyber Assistant"
          />
          <button
            type="submit"
            className="assistant-send"
            disabled={isReplying || !input.trim()}
            aria-label="Send message"
          >
            <SendHorizontal size={18} />
          </button>
        </form>
      </section>
    </div>
  );
}

export default CyberAssistant;
