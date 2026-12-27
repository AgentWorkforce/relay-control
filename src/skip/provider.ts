import WebSocket from "ws";
import { readSecret } from "../config.js";
import { boundedJson, skipChat } from "./chat-model.js";
import { providerKeyMissing, SkipProviderRefusal, voiceSessionId, type SkipProvider, type voicePersonas } from "./desktop.js";

/** Speaking styles. The text lives only here; a client sends an id, never prompt text. */
const personaStyles: Record<(typeof voicePersonas)[number], string | null> = {
  standard: null,
  pirate: "Talk like a salty old sea dog: pirate slang, nautical turns of phrase and the odd \"arr\". Keep names, numbers, file names and results exactly right.",
  noir: "Talk like a hard-boiled 1940s detective narrating a case: short punchy lines, a dry wit and the odd moody simile.",
  hype: "Talk like a hype man with big, upbeat energy. Celebrate wins and good news, cheer them on, and keep every answer short.",
  narrator: "Talk like a calm nature-documentary narrator: slow, soothing and gently curious, with unhurried pauses.",
};
const personaGuardrail = "This style changes only your tone, pace and word choice. It never changes facts, never invents results, never skips the on-screen confirmation for destructive actions, and you keep delegating exactly as above.";

/** The live prompt, matching Cloud's voice broker. `agent` is already validated as a Relay agent name. */
export function voiceInstructions(agent: string, persona: keyof typeof personaStyles = "standard"): string {
  const name = agent.toLowerCase() === "skip" ? "Skip" : agent;
  const style = personaStyles[persona];
  const lines = [
    `You are the voice of ${name}, the person's Agent Relay agent, on a phone call.`,
    "Speak naturally in short, plain sentences. Never read out code, markdown, lists or links.",
    "Delegate every request about their work, code, projects, files, messages, or anything that needs facts or actions.",
    "Handle only greetings, clarifying what they want, repeating yourself, and confirming what you heard.",
    `While a delegated request runs, say briefly that ${name} is on it, then wait for the result.`,
    "Never say an action happened unless the delegated result says it did, and never make up results.",
    "Destructive actions such as deleting, deploying, merging, pushing, paying or revoking need the person to confirm on screen in the app. Voice alone is never approval.",
  ];
  if (style) lines.push("", `Speaking style: ${style}`, personaGuardrail);
  return lines.join("\n");
}

export function skipProvider(env = process.env): SkipProvider {
  const chatKey = readSecret(env, "SELFHOST_SKIP_CHAT_KEY");
  const voiceKey = readSecret(env, "SELFHOST_SKIP_VOICE_KEY");
  const provider: SkipProvider = {};
  // SELFHOST_SKIP_CHAT_KEY is an Anthropic key.
  const serverKey = chatKey ? { provider: "anthropic", key: chatKey } : undefined;
  provider.chat = (input, tool, workspaceKey) => {
    const credential = workspaceKey ?? serverKey;
    if (!credential) throw providerKeyMissing();
    return skipChat({
      ...credential, workspaceOwned: Boolean(workspaceKey), anthropicModel: env.SELFHOST_SKIP_CHAT_MODEL,
    }, input, tool);
  };
  if (voiceKey) {
    provider.start = async input => {
      let budget = 6000;
      const history = [];
      for (const turn of [...input.history].reverse()) {
        const text = turn.text.trim();
        if (!text) continue;
        const cost = 8 + Math.ceil([...text].reduce((n, ch) => n + (ch.charCodeAt(0) <= 127 ? 0.5 : 2), 0));
        if (cost > budget) break;
        budget -= cost;
        history.unshift({ role: turn.role, text });
      }
      const response = await fetch("https://api.openai.com/v1/live/sessions", {
        method: "POST", redirect: "error", signal: AbortSignal.timeout(8000),
        headers: { authorization: `Bearer ${voiceKey}`, "content-type": "application/json" },
        body: JSON.stringify({
          session: {
            model: "gpt-live-1.1", store: false, delegation: { type: "client" },
            instructions: voiceInstructions(input.agent, input.persona),
            ...(input.voice ? { audio: { output: { voice: input.voice } } } : {}),
            input: history.map(({ role, text }) => ({ type: "message", role, content: [{ type: role === "user" ? "input_text" : "output_text", text }] })),
          },
          transport: { type: "webrtc", sdp: input.sdp },
        }),
      });
      if (!response.ok) {
        await response.body?.cancel();
        if (response.status >= 400 && response.status < 500) throw new SkipProviderRefusal();
        throw new Error("Voice provider unavailable");
      }
      const answer = await boundedJson(response) as { session?: { id?: string }; transport?: { sdp?: string } };
      const sessionId = answer.session?.id;
      if (typeof sessionId !== "string" || !voiceSessionId.test(sessionId)) throw new Error("Invalid provider session");
      return { sessionId, sdp: typeof answer.transport?.sdp === "string" ? answer.transport.sdp : "" };
    };
    provider.close = sessionId => closeSession(voiceKey, sessionId);
  }
  return provider;
}

function closeSession(key: string, id: string): Promise<boolean> {
  return new Promise(resolve => {
    const socket = new WebSocket(`wss://api.openai.com/v1/live/sessions/${encodeURIComponent(id)}/attach`, {
      headers: { authorization: `Bearer ${key}` }, handshakeTimeout: 3000, maxPayload: 64 * 1024,
    });
    const finish = (confirmed: boolean) => {
      clearTimeout(timer);
      resolve(confirmed);
      if (socket.readyState !== WebSocket.CLOSED) socket.terminate();
    };
    const timer = setTimeout(() => finish(false), 3000);
    socket.once("open", () => socket.send(JSON.stringify({ type: "session.close" })));
    socket.on("message", data => {
      try { if (JSON.parse(data.toString()).type === "session.closed") finish(true); } catch { /* Wait for confirmation. */ }
    });
    socket.once("unexpected-response", (_req, res) => {
      res.destroy();
      finish(res.statusCode === 404 || res.statusCode === 410);
    });
    socket.on("error", () => finish(false));
    socket.once("close", () => finish(false));
  });
}
