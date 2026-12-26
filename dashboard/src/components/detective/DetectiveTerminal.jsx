import React, { useEffect, useRef, useState } from "react";

const MAX_DISPLAY_ENTRIES = 60;
const ALL_SAFE_SANDBOX_COMMANDS = [
  "apt",
  "apt-get",
  "cat",
  "cd",
  "chmod",
  "chown",
  "clear",
  "cp",
  "cut",
  "date",
  "df",
  "dig",
  "echo",
  "env",
  "exit",
  "file",
  "free",
  "grep",
  "head",
  "help",
  "history",
  "hostname",
  "id",
  "ifconfig",
  "ip",
  "logout",
  "ls",
  "lsblk",
  "lsb_release",
  "lscpu",
  "man",
  "mkdir",
  "mv",
  "neofetch",
  "netstat",
  "nmap",
  "nslookup",
  "ping",
  "ps",
  "pwd",
  "sort",
  "ss",
  "stat",
  "su",
  "sudo",
  "systemctl",
  "tail",
  "touch",
  "type",
  "uname",
  "uniq",
  "uptime",
  "wc",
  "which",
  "whoami",
  "whois",
];

const LAB_DIR = "/home/detective/lab";
const DETECTIVE_HOME = "/home/detective";
const ROOT_HOME = "/root";

const FAKE_DIRS = {
  "/": [
    { name: "bin", type: "dir", owner: "root", size: 4096 },
    { name: "etc", type: "dir", owner: "root", size: 4096 },
    { name: "home", type: "dir", owner: "root", size: 4096 },
    { name: "root", type: "dir", owner: "root", size: 4096, mode: "drwx------" },
    { name: "tmp", type: "dir", owner: "root", size: 4096, mode: "drwxrwxrwt" },
    { name: "var", type: "dir", owner: "root", size: 4096 },
  ],
  "/bin": [
    { name: "cat", type: "file", owner: "root", size: 35280 },
    { name: "grep", type: "file", owner: "root", size: 184240 },
    { name: "ls", type: "file", owner: "root", size: 142144 },
  ],
  "/etc": [
    { name: "hostname", type: "file", owner: "root", size: 19 },
    { name: "hosts", type: "file", owner: "root", size: 59 },
    { name: "os-release", type: "file", owner: "root", size: 112 },
  ],
  "/home": [{ name: "detective", type: "dir", owner: "detective", size: 4096 }],
  "/home/detective": [
    { name: ".bashrc", type: "file", owner: "detective", size: 62, hidden: true },
    { name: "lab", type: "dir", owner: "detective", size: 4096 },
  ],
  "/root": [
    { name: ".bashrc", type: "file", owner: "root", size: 54, hidden: true },
    { name: ".profile", type: "file", owner: "root", size: 49, hidden: true },
  ],
  "/tmp": [],
  "/var": [{ name: "log", type: "dir", owner: "root", size: 4096 }],
  "/var/log": [
    { name: "nginx", type: "dir", owner: "root", size: 4096 },
    { name: "syslog", type: "file", owner: "root", size: 96 },
  ],
  "/var/log/nginx": [],
};

const FAKE_FILES = {
  "/etc/hostname": "lab-workstation-01",
  "/etc/hosts": "127.0.0.1 localhost\n192.0.2.10 lab-workstation-01 (simulated)",
  "/etc/os-release":
    'PRETTY_NAME="Kali GNU/Linux Rolling (BaitScribe simulated sandbox)"\nID=kali\nVERSION_CODENAME=kali-sandbox',
  "/home/detective/.bashrc":
    "# Simulated detective shell config\ncd ~/lab # mission logs live in /home/detective/lab",
  "/root/.bashrc": "# Simulated root shell config (read-only sandbox)",
  "/root/.profile": "# Simulated root profile (read-only sandbox)",
  "/var/log/syslog":
    "2026-12-01T00:00:00Z lab-workstation-01 kernel: [simulated] virtual read-only sandbox started",
};

function normalizeFakePath(rawPath, current, isRoot) {
  const home = isRoot ? ROOT_HOME : DETECTIVE_HOME;
  let expanded = rawPath;
  if (!expanded || expanded === "~") {
    expanded = home;
  } else if (expanded.startsWith("~/")) {
    expanded = `${home}/${expanded.slice(2)}`;
  } else if (!expanded.startsWith("/")) {
    expanded = `${current === "/" ? "" : current}/${expanded}`;
  }
  const resolved = [];
  for (const seg of expanded.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      resolved.pop();
    } else {
      resolved.push(seg);
    }
  }
  return resolved.length === 0 ? "/" : `/${resolved.join("/")}`;
}

function isKnownFakeDir(path) {
  return path === LAB_DIR || Object.prototype.hasOwnProperty.call(FAKE_DIRS, path);
}

function formatFakeDirListing(dirPath, flags) {
  const showAll = flags.includes("a");
  const longFmt = flags.includes("l");
  const reverse = flags.includes("r");
  const human = flags.includes("h");
  const baseEntries = [...(FAKE_DIRS[dirPath] || [])].filter((item) => showAll || !item.hidden);
  if (showAll) {
    baseEntries.unshift(
      { name: ".", type: "dir", owner: dirPath.startsWith("/home/detective") ? "detective" : "root", size: 4096 },
      { name: "..", type: "dir", owner: "root", size: 4096 }
    );
  }
  if (reverse) {
    baseEntries.reverse();
  }
  if (baseEntries.length === 0) {
    return "";
  }
  if (!longFmt) {
    return baseEntries.map((item) => item.name).join("  ");
  }
  const lines = [`total ${baseEntries.length} (simulated)`];
  for (const item of baseEntries) {
    const mode = item.mode || (item.type === "dir" ? "drwxr-xr-x" : "-rw-r--r--");
    const sz = human
      ? item.size >= 1024
        ? `${(item.size / 1024).toFixed(1)}K`
        : `${item.size}B`
      : String(item.size);
    lines.push(`${mode} 1 ${item.owner} ${item.owner} ${sz.padStart(6)} Dec 01 02:30 ${item.name}`);
  }
  return lines.join("\n");
}

function formatPromptLabel(isRoot, cwd) {
  if (isRoot) {
    if (cwd === ROOT_HOME) return "root@lab:~#";
    if (cwd.startsWith(`${ROOT_HOME}/`)) return `root@lab:~${cwd.slice(ROOT_HOME.length)}#`;
    return `root@lab:${cwd}#`;
  }
  if (cwd === DETECTIVE_HOME) return "detective@lab:~$";
  if (cwd.startsWith(`${DETECTIVE_HOME}/`)) return `detective@lab:~${cwd.slice(DETECTIVE_HOME.length)}$`;
  return `detective@lab:${cwd}$`;
}

function parseSimpleLs(tokens) {
  let flags = "";
  let target = null;
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok.startsWith("-") && tok.length > 1) {
      if (!/^-[lart1h]+$/.test(tok)) return null;
      flags += tok.slice(1);
    } else if (target === null) {
      target = tok;
    } else {
      return null;
    }
  }
  return { flags, target };
}

function isSimpleFileReadCommand(cmd) {
  return ["cat", "head", "tail", "grep", "wc", "sort", "uniq", "cut", "file", "stat"].includes(cmd);
}

export function DetectiveTerminal({
  missionId,
  allowedFiles = [],
  allowedCommands = [],
  commandsUsed = 0,
  commandLimit = 150,
  rateLimitSeconds = 0,
  running = false,
  onRunCommand,
}) {
  const [commandInput, setCommandInput] = useState("");
  const [entries, setEntries] = useState([]);
  const [history, setHistory] = useState([]);
  const [historyIdx, setHistoryIdx] = useState(-1);
  const [draftBeforeHistory, setDraftBeforeHistory] = useState("");
  const [copiedId, setCopiedId] = useState(null);
  const [isRoot, setIsRoot] = useState(false);
  const [cwd, setCwd] = useState(LAB_DIR);
  const [prevCwd, setPrevCwd] = useState(LAB_DIR);
  const [rootReturnCwd, setRootReturnCwd] = useState(LAB_DIR);
  const inputRef = useRef(null);
  const scrollEndRef = useRef(null);
  const prevRunningRef = useRef(running);

  useEffect(() => {
    setEntries([]);
    setCommandInput("");
    setHistory([]);
    setHistoryIdx(-1);
    setDraftBeforeHistory("");
    setIsRoot(false);
    setCwd(LAB_DIR);
    setPrevCwd(LAB_DIR);
    setRootReturnCwd(LAB_DIR);
  }, [missionId]);

  useEffect(() => {
    if (prevRunningRef.current && !running) {
      inputRef.current?.focus();
    }
    prevRunningRef.current = running;
  }, [running]);

  useEffect(() => {
    if (scrollEndRef.current && typeof scrollEndRef.current.scrollIntoView === "function") {
      scrollEndRef.current.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }, [entries.length, running]);

  const remaining = Math.max(0, commandLimit - commandsUsed);

  async function execute(cmdText) {
    const trimmed = String(cmdText || "").trim();
    if (!trimmed || running || rateLimitSeconds > 0 || remaining <= 0) {
      return;
    }
    setHistory((prev) => {
      const next = prev[prev.length - 1] === trimmed ? prev : [...prev, trimmed];
      return next.slice(-50);
    });
    setHistoryIdx(-1);
    setDraftBeforeHistory("");
    setCommandInput("");

    function appendLocalEntry(outputText, ok = true, truncated = false) {
      setEntries((prev) =>
        [
          ...prev,
          {
            id: `${Date.now()}-${prev.length}`,
            prompt: activePrompt,
            isRoot,
            command: trimmed,
            output: String(outputText ?? ""),
            ok,
            truncated,
          },
        ].slice(-MAX_DISPLAY_ENTRIES)
      );
    }

    const activePrompt = formatPromptLabel(isRoot, cwd);

    if (trimmed === "clear") {
      setEntries([]);
      return;
    }

    // Parse simple whitespace tokens for virtual filesystem consistency (zero OS access)
    const tokens = trimmed.split(/\s+/);
    const hasSudoPrefix = tokens[0] === "sudo" && tokens.length > 1;
    const effectiveRoot = isRoot || hasSudoPrefix;
    const innerTokens = hasSudoPrefix && !["-l", "-i", "-s", "su"].includes(tokens[1])
      ? tokens.slice(1)
      : tokens;
    const innerCmd = innerTokens[0];

    // 1. User switching: login shell (`su -`, `sudo su -`, `sudo -i`) enters /root;
    //    non-login (`sudo su`, `su`, `sudo -s`) keeps current working directory honestly.
    const isLoginElevate =
      /^(sudo\s+(su\s+-(\s+root)?|-i)|su\s+-(\s+root)?)$/.test(trimmed);
    const isKeepDirElevate =
      /^(sudo\s+(su(\s+root)?|-s)|su(\s+root)?)$/.test(trimmed);
    const isExit = /^(exit|logout)$/.test(trimmed);

    if (isExit) {
      if (!isRoot) {
        appendLocalEntry("[simulated] Already in detective session.", true);
        return;
      }
      const nextBack = rootReturnCwd || LAB_DIR;
      setIsRoot(false);
      setPrevCwd(cwd);
      setCwd(nextBack);
      appendLocalEntry("[simulated] Returned to detective session.", true);
      return;
    }

    if (isLoginElevate || isKeepDirElevate) {
      const result = await onRunCommand(trimmed);
      if (!result) return;
      if (result.ok) {
        if (!isRoot) setRootReturnCwd(cwd);
        setIsRoot(true);
        if (isLoginElevate) {
          setPrevCwd(cwd);
          setCwd(ROOT_HOME);
          appendLocalEntry(
            `[simulated] Login shell switched to root (${ROOT_HOME}). Mission logs are in ${LAB_DIR}. Type 'exit' to return.`,
            true
          );
          return;
        }
        appendLocalEntry(
          `[simulated] Switched to root (staying in ${cwd}). Use 'sudo su -' or 'cd /root' to open /root. Type 'exit' to return.`,
          true
        );
        return;
      }
      appendLocalEntry(result.output, false, Boolean(result.truncated));
      return;
    }

    // 2. Virtual `cd` with permission check (/root requires root), relative paths, `~`, and `-`
    if (innerCmd === "cd" && innerTokens.length <= 2) {
      const arg = innerTokens[1] || "";
      const target = arg === "-" ? prevCwd : normalizeFakePath(arg, cwd, effectiveRoot);
      if (!isKnownFakeDir(target)) {
        appendLocalEntry(`cd: ${arg || target}: No such directory in simulated lab.`, false);
        return;
      }
      if ((target === ROOT_HOME || target.startsWith(`${ROOT_HOME}/`)) && !effectiveRoot) {
        appendLocalEntry("cd: /root: Permission denied (use 'sudo su -' to enter /root).", false);
        return;
      }
      if (!hasSudoPrefix) {
        setPrevCwd(cwd);
        setCwd(target);
      }
      appendLocalEntry(arg === "-" ? target : "", true);
      return;
    }

    // 3. Virtual identity & environment consistent with active root/cwd state
    if (innerCmd === "pwd" && innerTokens.length === 1) {
      appendLocalEntry(cwd, true);
      return;
    }
    if (innerCmd === "whoami" && innerTokens.length === 1) {
      appendLocalEntry(effectiveRoot ? "root" : "detective", true);
      return;
    }
    if (innerCmd === "id" && innerTokens.length === 1) {
      appendLocalEntry(
        effectiveRoot
          ? "uid=0(root) gid=0(root) groups=0(root) (simulated)"
          : "uid=1001(detective) gid=1001(detective) groups=1001(detective)",
        true
      );
      return;
    }
    if (innerCmd === "env" && innerTokens.length === 1) {
      const u = effectiveRoot ? "root" : "detective";
      const h = effectiveRoot ? ROOT_HOME : DETECTIVE_HOME;
      appendLocalEntry(
        [
          `USER=${u}`,
          `HOME=${h}`,
          `PWD=${cwd}`,
          "SHELL=/virtual/readonly-sh",
          "LAB_MODE=read-only-simulated",
          "HOST_IP=192.0.2.10",
        ].join("\n"),
        true
      );
      return;
    }

    // 4. Virtual directory-aware `ls` (mission logs appear ONLY in /home/detective/lab)
    if (innerCmd === "ls" && !trimmed.includes("|")) {
      const parsedLs = parseSimpleLs(innerTokens);
      if (parsedLs) {
        const targetDir = parsedLs.target
          ? normalizeFakePath(parsedLs.target, cwd, effectiveRoot)
          : cwd;
        if (!isKnownFakeDir(targetDir)) {
          appendLocalEntry(
            `ls: cannot access '${parsedLs.target}': No such file or directory`,
            false
          );
          return;
        }
        if ((targetDir === ROOT_HOME || targetDir.startsWith(`${ROOT_HOME}/`)) && !effectiveRoot) {
          appendLocalEntry(`ls: cannot open directory '${targetDir}': Permission denied`, false);
          return;
        }
        if (targetDir !== LAB_DIR) {
          appendLocalEntry(formatFakeDirListing(targetDir, parsedLs.flags), true);
          return;
        }
        // Listing /home/detective/lab from elsewhere: proxy clean `ls` flags to backend
        const backendLs = `ls${parsedLs.flags ? ` -${parsedLs.flags}` : ""}`;
        const result = await onRunCommand(hasSudoPrefix ? `sudo ${backendLs}` : backendLs);
        if (!result) return;
        appendLocalEntry(result.output, Boolean(result.ok), Boolean(result.truncated));
        return;
      }
    }

    // 5. Enforce directory isolation for file-reading commands & pipes outside /home/detective/lab
    if (cwd !== LAB_DIR && isSimpleFileReadCommand(innerCmd) && innerTokens.length >= 2) {
      if (trimmed.includes("|")) {
        const refMissionFile = allowedFiles.find((fname) => tokens.includes(fname));
        if (refMissionFile) {
          appendLocalEntry(
            `${innerCmd}: ${refMissionFile}: No such file or directory (current dir: ${cwd}; mission logs are in ${LAB_DIR})`,
            false
          );
          return;
        }
      } else {
        const candidateArg = innerTokens[innerTokens.length - 1];
        const looksLikeMissionFile = allowedFiles.includes(candidateArg);
        const absCandidate = normalizeFakePath(candidateArg, cwd, effectiveRoot);
        if (
          !candidateArg.startsWith("-") &&
          Object.prototype.hasOwnProperty.call(FAKE_FILES, absCandidate)
        ) {
          if (absCandidate.startsWith(`${ROOT_HOME}/`) && !effectiveRoot) {
            appendLocalEntry(`${innerCmd}: ${candidateArg}: Permission denied`, false);
            return;
          }
          if (innerCmd === "cat" || innerCmd === "head" || innerCmd === "tail") {
            appendLocalEntry(FAKE_FILES[absCandidate], true);
            return;
          }
          if (innerCmd === "wc") {
            const text = FAKE_FILES[absCandidate];
            const lines = text.split("\n").length;
            const words = text.trim() ? text.trim().split(/\s+/).length : 0;
            appendLocalEntry(`${lines} ${words} ${text.length} ${candidateArg}`, true);
            return;
          }
        }
        if (looksLikeMissionFile || (!candidateArg.includes("/") && !candidateArg.startsWith("-"))) {
          appendLocalEntry(
            `${innerCmd}: ${candidateArg}: No such file or directory (current dir: ${cwd}; mission logs are in ${LAB_DIR})`,
            false
          );
          return;
        }
      }
    }

    const result = await onRunCommand(trimmed);
    if (!result) {
      return;
    }
    appendLocalEntry(result.output, Boolean(result.ok), Boolean(result.truncated));
  }

  function handleSubmit(e) {
    e.preventDefault();
    execute(commandInput);
  }

  function handleTabAutocomplete() {
    const parts = commandInput.split(" ");
    const current = parts[parts.length - 1] || "";
    const candidates =
      parts.length <= 1
        ? ALL_SAFE_SANDBOX_COMMANDS
        : [...allowedFiles, ...ALL_SAFE_SANDBOX_COMMANDS];
    const matches = candidates.filter((item) => item.startsWith(current) && item !== current);
    if (matches.length === 1) {
      parts[parts.length - 1] = matches[0];
      setCommandInput(parts.join(" ") + (parts.length === 1 ? " " : ""));
    }
  }

  function handleKeyDown(e) {
    if (e.key === "ArrowUp") {
      if (history.length === 0) return;
      e.preventDefault();
      if (historyIdx === -1) {
        setDraftBeforeHistory(commandInput);
        const nextIdx = history.length - 1;
        setHistoryIdx(nextIdx);
        setCommandInput(history[nextIdx]);
      } else if (historyIdx > 0) {
        const nextIdx = historyIdx - 1;
        setHistoryIdx(nextIdx);
        setCommandInput(history[nextIdx]);
      }
      return;
    }
    if (e.key === "ArrowDown") {
      if (historyIdx === -1) return;
      e.preventDefault();
      if (historyIdx < history.length - 1) {
        const nextIdx = historyIdx + 1;
        setHistoryIdx(nextIdx);
        setCommandInput(history[nextIdx]);
      } else {
        setHistoryIdx(-1);
        setCommandInput(draftBeforeHistory);
      }
      return;
    }
    if (e.key === "Tab") {
      e.preventDefault();
      handleTabAutocomplete();
      return;
    }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l") {
      e.preventDefault();
      setEntries([]);
    }
  }

  async function copyOutput(entry) {
    try {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(entry.output);
        setCopiedId(entry.id);
        setTimeout(() => setCopiedId(null), 1200);
      }
    } catch {
      // Clipboard optional; never disrupt terminal flow.
    }
  }

  function handleTerminalBodyClick(e) {
    if (e.target.closest("button")) return;
    if (typeof window !== "undefined" && window.getSelection?.()?.toString()) return;
    inputRef.current?.focus();
  }

  return (
    <section className="det-term-shell" aria-label="Simulated virtual log terminal">
      <div className="det-term-topbar">
        <div className="det-term-title-group">
          <span className="det-term-dot det-dot-red" aria-hidden="true" />
          <span className="det-term-dot det-dot-amber" aria-hidden="true" />
          <span className="det-term-dot det-dot-green" aria-hidden="true" />
          <span className="det-term-label mono">VIRTUAL TERMINAL // READ-ONLY IN-MEMORY</span>
        </div>
        <div className="det-term-actions">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setEntries([])}
            disabled={entries.length === 0}
          >
            Clear
          </button>
        </div>
      </div>

      <div
        className="det-term-output mono"
        role="log"
        aria-live="polite"
        aria-label="Terminal output history"
        onClick={handleTerminalBodyClick}
      >
        {entries.length === 0 && !running && (
          <div className="det-term-empty">
            Simulated SOC lab terminal — type{" "}
            <span className="det-term-em">help</span> to list commands.
          </div>
        )}

        {entries.map((entry) => (
          <div key={entry.id} className="det-term-block">
            <div className="det-term-cmd-row">
              <span
                className={
                  entry.isRoot ? "det-term-prompt det-term-prompt-root" : "det-term-prompt"
                }
              >
                {entry.prompt || "detective@lab:~/lab$"}
              </span>{" "}
              <span className="det-term-cmd-text">{entry.command}</span>
              <button
                type="button"
                className="det-copy-btn"
                onClick={() => copyOutput(entry)}
                aria-label="Copy command output"
              >
                {copiedId === entry.id ? "Copied" : "Copy"}
              </button>
            </div>
            <pre className={entry.ok ? "det-term-stdout" : "det-term-stderr"}>
              {entry.output || "(no output)"}
            </pre>
            {entry.truncated && (
              <div className="det-trunc-pill" role="status">
                OUTPUT TRUNCATED — narrow your query with grep or head/tail
              </div>
            )}
          </div>
        ))}

        {running ? (
          <div className="det-term-running">Running command inside virtual sandbox...</div>
        ) : (
          <form onSubmit={handleSubmit} className="det-term-inline-form">
            <label
              htmlFor="det-terminal-input"
              className={
                isRoot ? "det-term-prompt det-term-prompt-root mono" : "det-term-prompt mono"
              }
            >
              {formatPromptLabel(isRoot, cwd)}
            </label>
            <input
              id="det-terminal-input"
              ref={inputRef}
              type="text"
              className="det-term-inline-input mono"
              value={commandInput}
              onChange={(e) => {
                setCommandInput(e.target.value);
                if (historyIdx !== -1) setHistoryIdx(-1);
              }}
              onKeyDown={handleKeyDown}
              placeholder={
                remaining <= 0
                  ? "mission command limit reached"
                  : rateLimitSeconds > 0
                    ? `rate limited — wait ${rateLimitSeconds}s`
                    : "type a command and press Enter..."
              }
              autoComplete="off"
              spellCheck={false}
              maxLength={256}
              disabled={rateLimitSeconds > 0 || remaining <= 0}
            />
          </form>
        )}
        <div ref={scrollEndRef} />
      </div>
    </section>
  );
}
