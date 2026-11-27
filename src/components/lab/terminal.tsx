"use client";
/**
 * Xterm.js front-end for the MockRuntime shell. Implements a small readline: cursor
 * movement, history, tab completion, heredoc / line continuation, Ctrl+C/L/U/A/E/W.
 */
import * as React from "react";
import type { Terminal as XTerm } from "@xterm/xterm";
import type { FitAddon } from "@xterm/addon-fit";
import type { MockRuntime } from "@/lib/runtime/runtime";
import type { EditorSession } from "@/lib/runtime/runtime";

export interface TerminalHandle {
  /** Print text (\n is converted) and redraw the prompt. */
  print(text: string): void;
  focus(): void;
  /** Re-attach to a new runtime (after reset) and clear the screen. */
  reset(banner?: string): void;
}

interface Props {
  runtime: MockRuntime;
  banner?: string;
  paused?: boolean;
  onEditor(session: EditorSession): void;
  onCommand?(command: string, code: number): void;
}

const crlf = (s: string) => s.replace(/\r?\n/g, "\r\n");

export const Terminal = React.forwardRef<TerminalHandle, Props>(function Terminal({ runtime, banner, paused, onEditor, onCommand }, ref) {
  const host = React.useRef<HTMLDivElement>(null);
  const term = React.useRef<XTerm | null>(null);
  const fit = React.useRef<FitAddon | null>(null);
  const rtRef = React.useRef(runtime);
  const pausedRef = React.useRef(!!paused);
  const cb = React.useRef({ onEditor, onCommand });
  cb.current = { onEditor, onCommand };
  rtRef.current = runtime;
  pausedRef.current = !!paused;

  // Line editor state lives in refs so the xterm data handler never goes stale.
  const st = React.useRef({ line: "", cursor: 0, pending: [] as string[], histIdx: -1, draft: "", lastTab: 0 });

  const promptText = React.useCallback(() => (st.current.pending.length ? "> " : rtRef.current.prompt()), []);

  const colorPrompt = React.useCallback((p: string) => {
    if (p === "> ") return p;
    const m = p.match(/^(root@[^:]+):(.*)# $/);
    return m ? `\x1b[1;32m${m[1]}\x1b[0m:\x1b[1;34m${m[2]}\x1b[0m# ` : p;
  }, []);

  const redraw = React.useCallback(() => {
    const t = term.current;
    if (!t) return;
    const s = st.current;
    t.write("\r\x1b[K" + colorPrompt(promptText()) + s.line);
    const back = s.line.length - s.cursor;
    if (back > 0) t.write(`\x1b[${back}D`);
  }, [colorPrompt, promptText]);

  const newPrompt = React.useCallback(() => {
    st.current.line = "";
    st.current.cursor = 0;
    term.current?.write(colorPrompt(promptText()));
  }, [colorPrompt, promptText]);

  const submit = React.useCallback(() => {
    const t = term.current!;
    const s = st.current;
    t.write("\r\n");
    const full = [...s.pending, s.line].join("\n");
    s.histIdx = -1;
    if (rtRef.current.needsContinuation(full)) {
      s.pending.push(s.line);
      newPrompt();
      return;
    }
    s.pending = [];
    if (!full.trim()) {
      newPrompt();
      return;
    }
    const res = rtRef.current.exec(full);
    if (res.clear) t.clear();
    if (res.output) t.write(crlf(res.output.endsWith("\n") || !res.output ? res.output : res.output + "\n"));
    cb.current.onCommand?.(full, res.code);
    if (res.editor) {
      cb.current.onEditor(res.editor);
      s.line = "";
      s.cursor = 0;
      return; // prompt is redrawn when the editor closes
    }
    newPrompt();
  }, [newPrompt]);

  const complete = React.useCallback(() => {
    const t = term.current!;
    const s = st.current;
    const before = s.line.slice(0, s.cursor);
    const after = s.line.slice(s.cursor);
    const { replacement, options } = rtRef.current.complete(before);
    if (replacement !== before) {
      s.line = replacement + after;
      s.cursor = replacement.length;
      redraw();
      return;
    }
    if (options.length) {
      const nowTs = Date.now();
      if (nowTs - s.lastTab < 600 || options.length <= 40) {
        t.write("\r\n" + options.join("  ") + "\r\n");
        redraw();
      }
      s.lastTab = nowTs;
    } else t.write("\x07");
  }, [redraw]);

  const historyMove = React.useCallback(
    (dir: -1 | 1) => {
      const s = st.current;
      const hist = rtRef.current.state.history;
      if (!hist.length) return;
      if (s.histIdx === -1) {
        if (dir === 1) return;
        s.draft = s.line;
        s.histIdx = hist.length - 1;
      } else {
        s.histIdx += dir;
        if (s.histIdx >= hist.length) {
          s.histIdx = -1;
          s.line = s.draft;
          s.cursor = s.line.length;
          redraw();
          return;
        }
        s.histIdx = Math.max(0, s.histIdx);
      }
      s.line = hist[s.histIdx].split("\n")[0];
      s.cursor = s.line.length;
      redraw();
    },
    [redraw],
  );

  const handleData = React.useCallback(
    (data: string) => {
      if (pausedRef.current) return;
      const t = term.current!;
      const s = st.current;
      // Pasted text: feed line by line.
      if (data.length > 1 && !data.startsWith("\x1b") && /[\r\n]/.test(data)) {
        const parts = data.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
        parts.forEach((part, i) => {
          s.line = s.line.slice(0, s.cursor) + part + s.line.slice(s.cursor);
          s.cursor += part.length;
          if (i < parts.length - 1) {
            redraw();
            submit();
          }
        });
        redraw();
        return;
      }
      switch (data) {
        case "\r":
          submit();
          return;
        case "\x7f":
        case "\b":
          if (s.cursor > 0) {
            s.line = s.line.slice(0, s.cursor - 1) + s.line.slice(s.cursor);
            s.cursor--;
            redraw();
          }
          return;
        case "\x1b[3~":
          if (s.cursor < s.line.length) {
            s.line = s.line.slice(0, s.cursor) + s.line.slice(s.cursor + 1);
            redraw();
          }
          return;
        case "\t":
          complete();
          return;
        case "\x03":
          t.write("^C\r\n");
          s.pending = [];
          s.histIdx = -1;
          newPrompt();
          return;
        case "\x0c":
          t.clear();
          redraw();
          return;
        case "\x15":
          s.line = s.line.slice(s.cursor);
          s.cursor = 0;
          redraw();
          return;
        case "\x0b":
          s.line = s.line.slice(0, s.cursor);
          redraw();
          return;
        case "\x17": {
          const before = s.line.slice(0, s.cursor).replace(/\S+\s*$/, "");
          s.line = before + s.line.slice(s.cursor);
          s.cursor = before.length;
          redraw();
          return;
        }
        case "\x01":
        case "\x1b[H":
        case "\x1bOH":
          s.cursor = 0;
          redraw();
          return;
        case "\x05":
        case "\x1b[F":
        case "\x1bOF":
          s.cursor = s.line.length;
          redraw();
          return;
        case "\x04":
          if (!s.line) t.write("\r\nlogout is disabled in the lab environment\r\n"), newPrompt();
          return;
        case "\x1b[A":
          historyMove(-1);
          return;
        case "\x1b[B":
          historyMove(1);
          return;
        case "\x1b[C":
          if (s.cursor < s.line.length) {
            s.cursor++;
            t.write(data);
          }
          return;
        case "\x1b[D":
          if (s.cursor > 0) {
            s.cursor--;
            t.write(data);
          }
          return;
      }
      if (data.startsWith("\x1b")) return; // ignore other escape sequences
      const printable = data.replace(/[\x00-\x1f]/g, "");
      if (!printable) return;
      s.line = s.line.slice(0, s.cursor) + printable + s.line.slice(s.cursor);
      s.cursor += printable.length;
      if (s.cursor === s.line.length) t.write(printable);
      else redraw();
    },
    [complete, historyMove, newPrompt, redraw, submit],
  );

  React.useImperativeHandle(
    ref,
    () => ({
      print(text: string) {
        if (text) term.current?.write(crlf(text));
        newPrompt();
        term.current?.focus();
      },
      focus() {
        term.current?.focus();
      },
      reset(b?: string) {
        const t = term.current;
        if (!t) return;
        t.reset();
        st.current = { line: "", cursor: 0, pending: [], histIdx: -1, draft: "", lastTab: 0 };
        if (b) t.write(crlf(b));
        newPrompt();
      },
    }),
    [newPrompt],
  );

  React.useEffect(() => {
    let disposed = false;
    let ro: ResizeObserver | null = null;
    (async () => {
      const [{ Terminal: XTermCtor }, { FitAddon: FitCtor }] = await Promise.all([import("@xterm/xterm"), import("@xterm/addon-fit")]);
      if (disposed || !host.current) return;
      const t = new XTermCtor({
        cursorBlink: true,
        convertEol: false,
        fontFamily: 'ui-monospace, "JetBrains Mono", "Cascadia Code", Menlo, Consolas, monospace',
        fontSize: 13,
        lineHeight: 1.25,
        scrollback: 5000,
        allowProposedApi: false,
        theme: {
          background: "#0b0d14",
          foreground: "#e5e7eb",
          cursor: "#38bdf8",
          selectionBackground: "#38bdf855",
          black: "#1f2430",
          red: "#f87171",
          green: "#4ade80",
          yellow: "#facc15",
          blue: "#60a5fa",
          magenta: "#c084fc",
          cyan: "#22d3ee",
          white: "#e5e7eb",
          brightBlack: "#6b7280",
        },
      });
      const f = new FitCtor();
      t.loadAddon(f);
      t.open(host.current);
      term.current = t;
      fit.current = f;
      try {
        f.fit();
      } catch {
        /* container not measurable yet */
      }
      t.onData(handleData);
      if (banner) t.write(crlf(banner));
      newPrompt();
      t.focus();
      ro = new ResizeObserver(() => {
        try {
          f.fit();
        } catch {
          /* ignore */
        }
      });
      ro.observe(host.current);
    })();
    return () => {
      disposed = true;
      ro?.disconnect();
      term.current?.dispose();
      term.current = null;
    };
    // The terminal is created once; runtime swaps go through reset().
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return <div ref={host} className="h-full w-full overflow-hidden bg-[#0b0d14]" onClick={() => term.current?.focus()} />;
});
