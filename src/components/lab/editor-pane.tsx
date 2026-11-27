"use client";
/**
 * In-browser stand-in for vi/vim/nano. vi mode supports NORMAL/INSERT, i a o O A I x dd u
 * and the ex commands :w :q :q! :wq :x (and ZZ). nano mode supports ^O (write) and ^X (exit).
 */
import * as React from "react";
import type { EditorSession } from "@/lib/runtime/runtime";
import { cn } from "@/lib/utils";

interface Props {
  session: EditorSession;
  /** Persist content; returns an error message to show, or null on success. */
  onSave(content: string): string | null;
  onClose(): void;
}

type Mode = "NORMAL" | "INSERT" | "COMMAND";

export function EditorPane({ session, onSave, onClose }: Props) {
  const [content, setContent] = React.useState(session.content);
  const [saved, setSaved] = React.useState(session.content);
  const [mode, setMode] = React.useState<Mode>(session.mode === "vi" ? "NORMAL" : "INSERT");
  const [cmd, setCmd] = React.useState("");
  const [status, setStatus] = React.useState<string>(session.isNew ? `"${session.path}" [New]` : `"${session.path}" ${session.content.split("\n").length}L, ${session.content.length}B`);
  const [nanoExit, setNanoExit] = React.useState(false);
  const area = React.useRef<HTMLTextAreaElement>(null);
  const cmdRef = React.useRef<HTMLInputElement>(null);
  const pendingKey = React.useRef("");
  const undo = React.useRef<string[]>([]);
  const dirty = content !== saved;
  const vi = session.mode === "vi";

  React.useEffect(() => {
    area.current?.focus();
    area.current?.setSelectionRange(0, 0);
  }, []);
  React.useEffect(() => {
    if (mode === "COMMAND") cmdRef.current?.focus();
    else area.current?.focus();
  }, [mode]);

  const write = (): boolean => {
    const err = onSave(content);
    if (err) {
      setStatus(err);
      return false;
    }
    setSaved(content);
    setStatus(`"${session.path}" ${content.split("\n").length}L, ${content.length}B written`);
    return true;
  };

  const runEx = (raw: string) => {
    const c = raw.trim();
    setCmd("");
    setMode("NORMAL");
    if (c === "w") return void write();
    if (c === "q") {
      if (dirty) return setStatus("E37: No write since last change (add ! to override)");
      return onClose();
    }
    if (c === "q!") return onClose();
    if (c === "wq" || c === "x" || c === "wq!") {
      if (!dirty && c === "x") return onClose();
      if (write()) onClose();
      return;
    }
    if (/^\d+$/.test(c)) {
      const lines = content.split("\n");
      const n = Math.min(lines.length, Math.max(1, Number(c)));
      const pos = lines.slice(0, n - 1).reduce((s, l) => s + l.length + 1, 0);
      area.current?.setSelectionRange(pos, pos);
      return;
    }
    if (c === "set number" || c === "set nu" || c === "syntax on" || c === "set paste") return;
    setStatus(`E492: Not an editor command: ${c}`);
  };

  const edit = (next: string, caret: number) => {
    undo.current.push(content);
    setContent(next);
    requestAnimationFrame(() => area.current?.setSelectionRange(caret, caret));
  };

  const onKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    const el = e.currentTarget;
    const pos = el.selectionStart;
    if (!vi) {
      if (e.ctrlKey && (e.key === "o" || e.key === "s")) {
        e.preventDefault();
        write();
      } else if (e.ctrlKey && e.key === "x") {
        e.preventDefault();
        if (dirty) setNanoExit(true);
        else onClose();
      } else if (e.key === "Tab") {
        e.preventDefault();
        edit(content.slice(0, pos) + "  " + content.slice(el.selectionEnd), pos + 2);
      }
      return;
    }
    if (mode === "INSERT") {
      if (e.key === "Escape" || (e.ctrlKey && e.key === "[")) {
        e.preventDefault();
        setMode("NORMAL");
      } else if (e.key === "Tab") {
        e.preventDefault();
        edit(content.slice(0, pos) + "  " + content.slice(el.selectionEnd), pos + 2);
      }
      return;
    }
    // NORMAL mode: let navigation keys through, swallow everything else.
    if (["ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "PageUp", "PageDown", "Home", "End"].includes(e.key) || e.ctrlKey || e.metaKey) return;
    e.preventDefault();
    const lineStart = content.lastIndexOf("\n", pos - 1) + 1;
    const nl = content.indexOf("\n", pos);
    const lineEnd = nl === -1 ? content.length : nl;
    const k = e.key;
    const combo = pendingKey.current + k;
    pendingKey.current = "";
    switch (combo) {
      case "i":
        return setMode("INSERT");
      case "a":
        el.setSelectionRange(Math.min(pos + 1, lineEnd), Math.min(pos + 1, lineEnd));
        return setMode("INSERT");
      case "A":
        el.setSelectionRange(lineEnd, lineEnd);
        return setMode("INSERT");
      case "I":
        el.setSelectionRange(lineStart, lineStart);
        return setMode("INSERT");
      case "o":
        edit(content.slice(0, lineEnd) + "\n" + content.slice(lineEnd), lineEnd + 1);
        return setMode("INSERT");
      case "O":
        edit(content.slice(0, lineStart) + "\n" + content.slice(lineStart), lineStart);
        return setMode("INSERT");
      case "x":
        if (pos < lineEnd) edit(content.slice(0, pos) + content.slice(pos + 1), pos);
        return;
      case "dd": {
        const end = nl === -1 ? content.length : nl + 1;
        const start = nl === -1 && lineStart > 0 ? lineStart - 1 : lineStart;
        return edit(content.slice(0, start) + content.slice(end), Math.min(start, content.length));
      }
      case "u": {
        const prev = undo.current.pop();
        if (prev !== undefined) setContent(prev);
        else setStatus("Already at oldest change");
        return;
      }
      case "h":
        return el.setSelectionRange(Math.max(lineStart, pos - 1), Math.max(lineStart, pos - 1));
      case "l":
        return el.setSelectionRange(Math.min(lineEnd, pos + 1), Math.min(lineEnd, pos + 1));
      case "0":
        return el.setSelectionRange(lineStart, lineStart);
      case "$":
        return el.setSelectionRange(lineEnd, lineEnd);
      case "G":
        return el.setSelectionRange(content.length, content.length);
      case "gg":
        return el.setSelectionRange(0, 0);
      case "ZZ":
        if (dirty && !write()) return;
        return onClose();
      case ":":
        return setMode("COMMAND");
      case "d":
      case "g":
      case "Z":
        pendingKey.current = combo;
        return;
    }
  };

  const lines = content.split("\n").length;

  return (
    <div className="flex h-full flex-col bg-[#0b0d14] font-mono text-[13px] text-zinc-200">
      <div className="flex items-center justify-between border-b border-zinc-800 bg-zinc-900 px-3 py-1 text-xs">
        <span>
          {vi ? "VIM" : "GNU nano 7.2"} · {session.kubectlEdit ? `kubectl edit ${session.kubectlEdit.kind.toLowerCase()}/${session.kubectlEdit.name}` : session.path}
          {dirty && <span className="ml-2 text-amber-400">[+]</span>}
        </span>
        <span className="text-zinc-500">{vi ? "Esc → NORMAL · i insert · :wq save & quit · :q! discard" : "^O write · ^X exit"}</span>
      </div>
      <div className="flex min-h-0 flex-1">
        <div className="select-none overflow-hidden border-r border-zinc-800 px-2 py-2 text-right text-zinc-600" aria-hidden>
          {Array.from({ length: lines }, (_, i) => (
            <div key={i} className="leading-5">
              {i + 1}
            </div>
          ))}
        </div>
        <textarea
          ref={area}
          value={content}
          onChange={(e) => {
            if (!vi || mode === "INSERT") setContent(e.target.value);
          }}
          onKeyDown={onKeyDown}
          readOnly={vi && mode !== "INSERT"}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          className={cn("min-h-0 flex-1 resize-none bg-transparent px-3 py-2 leading-5 outline-none", vi && mode === "NORMAL" && "caret-sky-400")}
          style={{ tabSize: 2 }}
          wrap="off"
        />
      </div>
      {nanoExit ? (
        <div className="flex items-center gap-4 border-t border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs">
          <span>Save modified buffer?</span>
          <button className="text-emerald-400" onClick={() => write() && onClose()}>
            Y Yes
          </button>
          <button className="text-red-400" onClick={onClose}>
            N No
          </button>
          <button className="text-zinc-400" onClick={() => setNanoExit(false)}>
            ^C Cancel
          </button>
        </div>
      ) : vi && mode === "COMMAND" ? (
        <form
          className="flex border-t border-zinc-800 bg-zinc-900 px-3 py-1"
          onSubmit={(e) => {
            e.preventDefault();
            runEx(cmd);
          }}
        >
          <span>:</span>
          <input
            ref={cmdRef}
            value={cmd}
            onChange={(e) => setCmd(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                setCmd("");
                setMode("NORMAL");
              }
            }}
            className="flex-1 bg-transparent outline-none"
            spellCheck={false}
          />
        </form>
      ) : (
        <div className="flex justify-between border-t border-zinc-800 bg-zinc-900 px-3 py-1 text-xs">
          <span className={cn(status.startsWith("E") ? "text-red-400" : "text-zinc-400")}>{vi && mode === "INSERT" ? "-- INSERT --" : status}</span>
          <span className="flex gap-3">
            <button className="text-zinc-400 hover:text-white" onClick={() => write()}>
              Save
            </button>
            <button className="text-zinc-400 hover:text-white" onClick={() => write() && onClose()}>
              Save &amp; close
            </button>
            <button className="text-zinc-400 hover:text-white" onClick={onClose}>
              Discard
            </button>
          </span>
        </div>
      )}
    </div>
  );
}
