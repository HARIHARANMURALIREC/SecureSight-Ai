import { FormEvent, useState } from "react";
import { Bot } from "lucide-react";
import { api } from "../services/api";

interface Msg {
  role: "user" | "assistant";
  text: string;
  notice?: string | null;
}

export function CopilotPage() {
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<Msg[]>([
    {
      role: "assistant",
      text: "I’m SecureSight AI. Ask about your latest authorized scans — why the score is low, what to fix first, or how to remediate a finding. I will not provide exploitation guidance.",
    },
  ]);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    const question = input.trim();
    if (!question) return;
    setInput("");
    setMessages((m) => [...m, { role: "user", text: question }]);
    setBusy(true);
    try {
      const res = await api<{ reply: string; source: string; fallback_notice?: string | null }>("/api/ai/copilot", {
        method: "POST",
        body: JSON.stringify({ message: question }),
      });
      setMessages((m) => [...m, { role: "assistant", text: res.reply, notice: res.fallback_notice }]);
    } catch {
      setMessages((m) => [...m, { role: "assistant", text: "I couldn’t reach the copilot service. Try again shortly." }]);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-4">
      <div>
        <h1 className="font-display text-4xl text-white">AI Security Copilot</h1>
        <p className="text-slate-400">Answers are scoped to your scans only.</p>
      </div>
      <div className="glass flex min-h-[28rem] flex-col rounded-3xl p-4">
        <div className="flex-1 space-y-3 overflow-y-auto">
          {messages.map((m, i) => (
            <div key={i} className={`rounded-2xl px-4 py-3 text-sm ${m.role === "user" ? "ml-8 bg-cyan-400/10" : "mr-8 bg-black/30"}`}>
              {m.role === "assistant" && <Bot className="mb-2 h-4 w-4 text-cyan-300" />}
              <p className="whitespace-pre-wrap">{m.text}</p>
              {m.notice && <p className="mt-2 text-xs text-amber-200">{m.notice}</p>}
            </div>
          ))}
        </div>
        <form onSubmit={onSubmit} className="mt-4 flex gap-2">
          <input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Why is my score low?"
            className="flex-1 rounded-xl border border-white/10 bg-black/40 px-3 py-2"
          />
          <button disabled={busy} className="rounded-xl bg-cyan-400 px-4 font-semibold text-slate-950">
            Send
          </button>
        </form>
      </div>
    </div>
  );
}
