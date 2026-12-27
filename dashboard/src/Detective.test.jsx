import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { DetectiveTab } from "./components/detective/DetectiveTab";

const XSS_SCRIPT = "<script>alert(1)</script>";
const XSS_IMG = '<img src="x" onerror="alert(1)">';

function jsonResp(payload, status = 200, headers = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers({ "content-type": "application/json", ...headers }),
    json: async () => payload,
  };
}

function makeSampleMissions(unlockedLevel = 1) {
  const specs = [
    {
      id: "level-01-meet-the-logs",
      level: 1,
      title: "Numeric Check",
      question_type: "number",
      story: "Story 1",
      task: "Count failures.",
      allowed_files: ["auth.log"],
      allowed_commands: ["help", "ls", "grep"],
      xp_reward: 100,
    },
    {
      id: "level-02-text-case",
      level: 2,
      title: "Text Check",
      question_type: "text",
      story: "Story 2",
      task: "Submit IP.",
      allowed_files: ["web.log"],
      allowed_commands: ["help", "ls", "grep"],
      xp_reward: 100,
    },
    {
      id: "level-03-choice-case",
      level: 3,
      title: "Choice Check",
      question_type: "choice",
      choices: ["Alpha", "Beta"],
      story: "Story 3",
      task: "Pick one.",
      allowed_files: ["api.log"],
      allowed_commands: ["help", "ls"],
      xp_reward: 100,
    },
    {
      id: "level-04-order-case",
      level: 4,
      title: "Order Check",
      question_type: "ordered_list",
      story: "Story 4",
      task: "Order these labels: step_a, step_b.",
      allowed_files: ["auth.log"],
      allowed_commands: ["help", "ls"],
      xp_reward: 100,
    },
    {
      id: "level-05-multi-case",
      level: 5,
      title: "Multi Verdict",
      question_type: "choice",
      choice_questions: [
        { prompt: "Q1:", options: ["One", "Two"] },
        { prompt: "Q2:", options: ["Three", "Four"] },
      ],
      story: "Story 5",
      task: "Pick both.",
      allowed_files: ["api.log"],
      allowed_commands: ["help", "ls"],
      xp_reward: 100,
    },
  ];
  return specs.map((s) =>
    s.level <= unlockedLevel
      ? {
          ...s,
          unlocked: true,
          completed: false,
          unverified_completed: false,
          is_unverified: false,
          best_stars: 0,
          unverified_best_stars: 0,
          hints_revealed: 0,
          total_hints: 3,
          terminal_commands_used: 0,
          terminal_command_limit: 150,
        }
      : {
          id: s.id,
          level: s.level,
          title: `Level ${s.level} (Locked)`,
          unlocked: false,
          completed: false,
          unverified_completed: false,
          is_unverified: false,
          best_stars: 0,
          unverified_best_stars: 0,
          xp_reward: s.xp_reward,
          hints_revealed: 0,
          total_hints: 3,
          terminal_commands_used: 0,
          terminal_command_limit: 150,
          story: null,
          task: null,
          question_type: null,
          choices: null,
          choice_questions: null,
          allowed_files: [],
          allowed_commands: [],
        }
  );
}

function makeProgress(missions, { unlockedLevel = 1, unvXp = 0, unvLevels = [], revealedHints = {} } = {}) {
  return {
    current_unlocked_level: unlockedLevel,
    verified_unlocked_level: 1,
    unverified_unlocked_level: unvLevels.length ? unlockedLevel : 1,
    total_xp: 0,
    verified_total_xp: 0,
    unverified_total_xp: unvXp,
    max_possible_xp: 500,
    completed_levels: [],
    unverified_completed_levels: unvLevels,
    completed_count: 0,
    unverified_completed_count: unvLevels.length,
    total_levels: missions.length,
    total_stars: 0,
    unverified_total_stars: 0,
    max_stars: missions.length * 3,
    has_unverified_progress: unvLevels.length > 0,
    terminal_max_commands_per_mission: 150,
    levels: missions.map((m) => ({
      mission_id: m.id,
      level: m.level,
      title: m.title,
      unlocked: m.unlocked,
      completed: m.completed,
      unverified_completed: unvLevels.includes(m.level),
      xp_awarded: 0,
      unverified_xp: unvLevels.includes(m.level) ? m.xp_reward : 0,
      xp_reward: m.xp_reward,
      best_stars: 0,
      unverified_best_stars: 0,
      wrong_attempts: 0,
      hints_revealed: (revealedHints[m.id] || []).length,
      unverified_hints_used: 0,
      terminal_commands_used: m.terminal_commands_used || 0,
      terminal_command_limit: 150,
      revealed_hints: revealedHints[m.id] || [],
      what_you_learned: null,
      first_completed_at_utc: null,
    })),
  };
}

function makeKaliData({ unlockedLevel = 1, completed = false } = {}) {
  return {
    current_unlocked_level: unlockedLevel,
    total_xp: completed ? 100 : 0,
    max_possible_xp: 8690,
    completed_count: completed ? 1 : 0,
    total_levels: 50,
    total_stars: completed ? 3 : 0,
    max_stars: 150,
    total_wrong_attempts: 0,
    total_hints_used: 0,
    total_commands_run: 0,
    levels: [
      {
        id: "kali-01-hidden-dotfile",
        level: 1,
        tier: "Beginner",
        title: "Hidden Note in Home",
        challenge_type: "password_gate",
        unlocked: true,
        completed,
        xp_reward: 100,
        xp_awarded: completed ? 100 : 0,
        best_stars: completed ? 3 : 0,
        wrong_attempts: 0,
        hints_revealed: 0,
        total_hints: 3,
        commands_used: 0,
        story: "Hidden dotfile check.",
        task: "Find and paste the unlock password.",
        recommended_commands: ["ls -la", "cat"],
        revealed_hints: [],
        what_you_learned: completed ? "Linux hides dotfiles from plain ls." : null,
      },
      {
        id: "kali-02-nested-vault",
        level: 2,
        tier: "Beginner",
        title: unlockedLevel >= 2 ? "The Nested Vault" : "Level 2 (Locked)",
        challenge_type: unlockedLevel >= 2 ? "password_gate" : null,
        unlocked: unlockedLevel >= 2,
        completed: false,
        xp_reward: 100,
        xp_awarded: 0,
        best_stars: 0,
        wrong_attempts: 0,
        hints_revealed: 0,
        total_hints: 3,
        commands_used: 0,
        story: null,
        task: null,
        recommended_commands: [],
        revealed_hints: [],
        what_you_learned: null,
      },
    ],
  };
}

function buildDemoSaves() {
  return [
    {
      id: "act-1-start",
      act_number: 1,
      label: "Act I Demo Save",
      description: "Starts at Level 1",
      opens_level: 1,
      unverified: true,
      progress_file: { format_version: 1, game_id: "baitscribe-soc-detective", total_xp: 0, levels: [] },
    },
    {
      id: "act-2-recon",
      act_number: 2,
      label: "Act II Demo Save",
      description: "Starts at Level 11",
      opens_level: 11,
      unverified: true,
      progress_file: { format_version: 1, game_id: "baitscribe-soc-detective", total_xp: 0, levels: [] },
    },
  ];
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("SOC Detective Tab (Phase 13)", () => {
  it("shows start screen when no session exists and avoids localStorage/sessionStorage", async () => {
    const lsGet = vi.spyOn(Storage.prototype, "getItem");
    const lsSet = vi.spyOn(Storage.prototype, "setItem");

    vi.stubGlobal(
      "fetch",
      vi.fn(async (url) => {
        if (String(url) === "/game/session") {
          return jsonResp({ detail: "Invalid or expired guest session." }, 401);
        }
        throw new Error(`Unexpected ${url}`);
      })
    );

    render(<DetectiveTab />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Start as guest/i })).toBeInTheDocument();
    });
    expect(screen.getByText(/24 hours/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Load progress file/i })).toBeInTheDocument();
    expect(lsGet).not.toHaveBeenCalled();
    expect(lsSet).not.toHaveBeenCalled();
  });

  it("renders XSS payloads in terminal output, hints, and learned notes as inert text and tracks history/truncation", async () => {
    let missions = makeSampleMissions(1);
    const revealedHints = {};
    const mockFetch = vi.fn(async (url, init = {}) => {
      const p = String(url);
      if (p === "/game/session") return jsonResp({ status: "active" });
      if (p === "/game/missions") return jsonResp({ missions });
      if (p === "/game/progress") return jsonResp(makeProgress(missions, { unlockedLevel: 1, revealedHints }));
      if (p === "/game/demo-saves") return jsonResp({ notice: "unverified", saves: buildDemoSaves() });
      if (p === "/game/kali/levels") return jsonResp(makeKaliData());
      if (p === `/game/missions/${missions[0].id}`) return jsonResp(missions[0]);
      if (p === "/game/terminal") {
        const body = JSON.parse(init.body || "{}");
        return jsonResp({
          output: `${body.command}: ${XSS_SCRIPT} ${XSS_IMG}`,
          truncated: true,
          ok: true,
        });
      }
      if (p === "/game/hint") {
        revealedHints[missions[0].id] = [{ tier: 1, text: `Hint ${XSS_IMG}` }];
        return jsonResp({
          mission_id: missions[0].id,
          tier: 1,
          hint: `Hint ${XSS_IMG}`,
          hints_revealed: 1,
          total_hints: 3,
          remaining_hints: 2,
          all_hints_revealed: false,
        });
      }
      if (p === "/game/answer") {
        return jsonResp({
          mission_id: missions[0].id,
          result: "correct",
          xp_earned: 100,
          total_xp: 100,
          stars_earned: 2,
          what_you_learned: `Learned ${XSS_SCRIPT}`,
          next_unlocked_level: 2,
        });
      }
      throw new Error(`Unexpected ${p}`);
    });
    vi.stubGlobal("fetch", mockFetch);

    const { container } = render(<DetectiveTab />);
    await waitFor(() => {
      expect(screen.getByText(/GUEST PLAYER DASHBOARD/i)).toBeInTheDocument();
    });
    expect(container.textContent).not.toMatch(/PORTABLE/i);
    fireEvent.click(screen.getByRole("button", { name: /Play SOC Detective/i }));
    await waitFor(() => {
      expect(screen.getByText(/50-Level Kill-Chain Map/i)).toBeInTheDocument();
    });
    // PROGRESS FILE must stay ONLY inside My Stats, hidden on SOC Detective map too
    expect(screen.queryByText(/PROGRESS FILE/i)).not.toBeInTheDocument();

    // Locked level shows "Locked" only and is disabled
    const lockedBtn = screen.getByRole("button", { name: /Level 2/i });
    expect(lockedBtn).toBeDisabled();
    expect(lockedBtn.textContent).toContain("Locked");
    expect(lockedBtn.textContent).not.toContain("Text Check");

    // Open Level 1 — terminal stays clean and progress-file bar is hidden inside mission
    fireEvent.click(screen.getByRole("button", { name: /Continue Level 1/i }));
    const termInput = await screen.findByLabelText("detective@lab:~/lab$");
    expect(screen.queryByText(/PROGRESS FILE/i)).not.toBeInTheDocument();

    expect(screen.getByText(/Recommended commands:/i)).toBeInTheDocument();
    expect(screen.queryByText(/Quick run:/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Also unlocked:/i)).not.toBeInTheDocument();
    expect(container.querySelector(".det-term-shell .det-meter-track")).toBeNull();

    // Non-root detective cannot cd /root
    fireEvent.change(termInput, { target: { value: "cd /root" } });
    fireEvent.submit(termInput.closest("form"));
    await waitFor(() => {
      expect(container.textContent).toContain("Permission denied");
    });

    fireEvent.change(termInput, { target: { value: "ls" } });
    fireEvent.submit(termInput.closest("form"));
    await waitFor(() => {
      expect(screen.getByText(/OUTPUT TRUNCATED/i)).toBeInTheDocument();
    });

    // ArrowUp recalls command history on fresh mounted input after ls completed
    const afterLsInput = await screen.findByLabelText("detective@lab:~/lab$");
    fireEvent.keyDown(afterLsInput, { key: "ArrowUp" });
    expect(afterLsInput.value).toBe("ls");

    // Non-login `sudo su` keeps /home/detective/lab honestly (NOT root@lab:~#)
    fireEvent.change(afterLsInput, { target: { value: "sudo su" } });
    fireEvent.submit(afterLsInput.closest("form"));
    const rootSameDirInput = await screen.findByLabelText("root@lab:/home/detective/lab#");
    expect(rootSameDirInput).toBeInTheDocument();

    // Login shell `sudo su -` enters /root (root@lab:~#), where auth.log/web.log do NOT exist
    fireEvent.change(rootSameDirInput, { target: { value: "sudo su -" } });
    fireEvent.submit(rootSameDirInput.closest("form"));
    const rootHomeInput = await screen.findByLabelText("root@lab:~#");

    fireEvent.change(rootHomeInput, { target: { value: "ls -a" } });
    fireEvent.submit(rootHomeInput.closest("form"));
    await waitFor(() => {
      expect(container.textContent).toContain(".bashrc");
    });
    const rootLsBlocks = Array.from(container.querySelectorAll(".det-term-block"));
    const lastLsOut = rootLsBlocks[rootLsBlocks.length - 1]?.textContent || "";
    expect(lastLsOut).not.toContain("auth.log");
    expect(lastLsOut).not.toContain("web.log");

    // Reading auth.log from /root (including via pipe) is blocked cleanly
    fireEvent.change(rootHomeInput, { target: { value: "cat auth.log" } });
    fireEvent.submit(rootHomeInput.closest("form"));
    await waitFor(() => {
      expect(container.textContent).toContain("No such file or directory");
    });

    fireEvent.change(rootHomeInput, { target: { value: "cat auth.log | grep failed" } });
    fireEvent.submit(rootHomeInput.closest("form"));
    await waitFor(() => {
      expect(container.querySelectorAll(".det-term-stderr").length).toBeGreaterThanOrEqual(2);
    });

    // exit restores detective@lab:~/lab$
    fireEvent.change(rootHomeInput, { target: { value: "exit" } });
    fireEvent.submit(rootHomeInput.closest("form"));
    await screen.findByLabelText("detective@lab:~/lab$");

    // Command-budget counter hidden from terminal header; Clear button remains visible
    expect(screen.queryByTestId("terminal-budget")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Clear$/i })).toBeInTheDocument();

    // Reveal hint and submit answer
    fireEvent.click(screen.getByRole("button", { name: /Reveal Hint/i }));
    await waitFor(() => {
      expect(container.textContent).toContain(`Hint ${XSS_IMG}`);
    });

    fireEvent.change(screen.getByLabelText(/Numeric Answer/i), { target: { value: "7" } });
    fireEvent.click(screen.getByRole("button", { name: /Submit Answer/i }));
    await waitFor(() => {
      expect(container.textContent).toContain(`Learned ${XSS_SCRIPT}`);
    });

    // Crucial XSS check: zero script tags and zero img tags created anywhere
    expect(container.querySelectorAll("script").length).toBe(0);
    expect(container.querySelectorAll("img").length).toBe(0);
  });

  it("supports all 5 question types including ordered_list reordering and multi-part choices", async () => {
    const missions = makeSampleMissions(5);
    const submitted = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url, init = {}) => {
        const p = String(url);
        if (p === "/game/session") return jsonResp({ status: "active" });
        if (p === "/game/missions") return jsonResp({ missions });
        if (p === "/game/progress") return jsonResp(makeProgress(missions, { unlockedLevel: 5 }));
        if (p === "/game/demo-saves") return jsonResp({ notice: "unverified", saves: buildDemoSaves() });
        if (p === "/game/kali/levels") return jsonResp(makeKaliData());
        const mHit = missions.find((m) => p === `/game/missions/${m.id}`);
        if (mHit) return jsonResp(mHit);
        if (p === "/game/answer") {
          submitted.push(JSON.parse(init.body || "{}"));
          return jsonResp({
            mission_id: submitted[submitted.length - 1].mission_id,
            result: "incorrect",
            xp_earned: 0,
            total_xp: 0,
            stars_earned: 0,
            what_you_learned: null,
            next_unlocked_level: null,
          });
        }
        throw new Error(`Unexpected ${p}`);
      })
    );

    render(<DetectiveTab />);
    await waitFor(() => {
      expect(screen.getByText(/GUEST PLAYER DASHBOARD/i)).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: /Play SOC Detective/i }));
    await waitFor(() => {
      expect(screen.getByText(/50-Level Kill-Chain Map/i)).toBeInTheDocument();
    });
    // PROGRESS FILE must stay ONLY inside My Stats, hidden on SOC Detective map too
    expect(screen.queryByText(/PROGRESS FILE/i)).not.toBeInTheDocument();

    // Text input (Level 2)
    fireEvent.click(screen.getByText("Text Check").closest("button"));
    const textInput = await screen.findByLabelText(/Text Answer/i);
    fireEvent.change(textInput, { target: { value: "192.0.2.55" } });
    fireEvent.click(screen.getByRole("button", { name: /Submit Answer/i }));
    await waitFor(() => {
      expect(submitted[0]).toEqual({ mission_id: "level-02-text-case", answer: "192.0.2.55" });
    });

    // Single choice (Level 3)
    fireEvent.click(screen.getByRole("button", { name: /Back to Level Map/i }));
    fireEvent.click(screen.getByText("Choice Check").closest("button"));
    fireEvent.click(await screen.findByLabelText("Beta"));
    fireEvent.click(screen.getByRole("button", { name: /Submit Answer/i }));
    await waitFor(() => {
      expect(submitted[1]).toEqual({ mission_id: "level-03-choice-case", answer: "Beta" });
    });

    // Ordered list (Level 4): add task labels & move step_b above step_a
    fireEvent.click(screen.getByRole("button", { name: /Back to Level Map/i }));
    fireEvent.click(screen.getByText("Order Check").closest("button"));
    await screen.findByText(/Add item in chronological/i);
    fireEvent.click(screen.getByRole("button", { name: /\+ step_a/i }));
    fireEvent.click(screen.getByRole("button", { name: /\+ step_b/i }));
    fireEvent.click(screen.getByRole("button", { name: /Move step_b up/i }));
    fireEvent.click(screen.getByRole("button", { name: /Submit Answer/i }));
    await waitFor(() => {
      expect(submitted[2].answer).toEqual(["step_b", "step_a"]);
    });

    // Multi-part choices (Level 5)
    fireEvent.click(screen.getByRole("button", { name: /Back to Level Map/i }));
    fireEvent.click(screen.getByText("Multi Verdict").closest("button"));
    await screen.findByText("Q1:");
    fireEvent.click(screen.getByLabelText("Two"));
    fireEvent.click(screen.getByLabelText("Three"));
    fireEvent.click(screen.getByRole("button", { name: /Submit Answer/i }));
    await waitFor(() => {
      expect(submitted[3].answer).toEqual(["Two", "Three"]);
    });
  });

  it("handles rate-limit countdown, demo save import (UNVERIFIED), export, and erase confirmation", async () => {
    let missions = makeSampleMissions(1);
    let erased = false;
    let importedCalls = 0;

    URL.createObjectURL = vi.fn(() => "blob:mock");
    URL.revokeObjectURL = vi.fn();

    vi.stubGlobal(
      "fetch",
      vi.fn(async (url, init = {}) => {
        const p = String(url);
        if (p === "/game/session") {
          if ((init.method || "GET") === "DELETE") {
            erased = true;
            return jsonResp({ status: "deleted", session_erased: true });
          }
          return erased
            ? jsonResp({ detail: "Invalid or expired guest session." }, 401)
            : jsonResp({ status: "active" });
        }
        if (p === "/game/missions") return jsonResp({ missions });
        if (p === "/game/progress") {
          return jsonResp(
            makeProgress(missions, {
              unlockedLevel: importedCalls > 0 ? 2 : 1,
              unvXp: importedCalls > 0 ? 100 : 0,
              unvLevels: importedCalls > 0 ? [1] : [],
            })
          );
        }
        if (p === "/game/demo-saves") return jsonResp({ notice: "unverified", saves: buildDemoSaves() });
        if (p === "/game/kali/levels") return jsonResp(makeKaliData());
        if (p === "/game/export") {
          return jsonResp({ format_version: 1, game_id: "baitscribe-soc-detective", total_xp: 0, levels: [] });
        }
        if (p === "/game/import") {
          importedCalls += 1;
          if (importedCalls === 1) {
            return jsonResp({ detail: "Too many progress import requests." }, 429, { "retry-after": "15" });
          }
          missions = makeSampleMissions(2);
          return jsonResp({
            status: "imported",
            verification_status: "unverified",
            imported_levels_count: 1,
            skipped_verified_count: 0,
            unverified_unlocked_level: 2,
            effective_unlocked_level: 2,
            verified_total_xp: 0,
            unverified_total_xp: 100,
            notice: "Imported progress is marked UNVERIFIED.",
          });
        }
        throw new Error(`Unexpected ${p}`);
      })
    );

    render(<DetectiveTab />);
    const progressToggle = await screen.findByRole("button", { name: /PROGRESS FILE/i });
    expect(progressToggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(progressToggle);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Download progress/i })).toBeInTheDocument();
    });

    // Download progress
    fireEvent.click(screen.getByRole("button", { name: /Download progress/i }));
    await waitFor(() => {
      expect(screen.getByText(/Downloaded baitscribe-detective-progress\.json/i)).toBeInTheDocument();
    });

    // Switch to SOC Detective map, expand Quick Demo Jump and trigger Act 2 Demo Save -> hits 429 countdown
    fireEvent.click(screen.getByRole("button", { name: /Play SOC Detective/i }));
    fireEvent.click(await screen.findByRole("button", { name: /Quick Demo Jump/i }));
    fireEvent.click(screen.getByRole("button", { name: /Act 2 → L11 \(Unverified\)/i }));
    await waitFor(() => {
      expect(screen.getByText(/15s/i)).toBeInTheDocument();
    });

    // Switch back to My Stats (only place PROGRESS FILE lives), upload JSON & erase
    fireEvent.click(screen.getByRole("button", { name: /My Stats/i }));
    fireEvent.click(await screen.findByRole("button", { name: /PROGRESS FILE/i }));
    const fileInput = screen.getByLabelText("Upload progress JSON file");
    const validFile = new File(
      [JSON.stringify({ format_version: 1, game_id: "baitscribe-soc-detective", total_xp: 0, levels: [] })],
      "save.json",
      { type: "application/json" }
    );
    fireEvent.change(fileInput, { target: { files: [validFile] } });
    await waitFor(() => {
      expect(screen.getAllByText(/UNVERIFIED/i).length).toBeGreaterThanOrEqual(2);
    });

    // Erase my data confirmation flow
    fireEvent.click(screen.getByRole("button", { name: /Erase my data/i }));
    fireEvent.click(screen.getByRole("button", { name: /Confirm Erase/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Start as guest/i })).toBeInTheDocument();
    });
  });

  it("returns to start screen with expiry notice on mid-session 401 and blocks oversize client uploads", async () => {
    const missions = makeSampleMissions(1);
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url) => {
        const p = String(url);
        if (p === "/game/session") return jsonResp({ status: "active" });
        if (p === "/game/missions") return jsonResp({ missions });
        if (p === "/game/progress") return jsonResp(makeProgress(missions, { unlockedLevel: 1 }));
        if (p === "/game/demo-saves") return jsonResp({ notice: "unverified", saves: buildDemoSaves() });
        if (p === "/game/kali/levels") return jsonResp(makeKaliData());
        if (p === `/game/missions/${missions[0].id}`) {
          return jsonResp({ detail: "Invalid or expired guest session." }, 401);
        }
        throw new Error(`Unexpected ${p}`);
      })
    );

    render(<DetectiveTab />);
    await waitFor(() => {
      expect(screen.getByText(/GUEST PLAYER DASHBOARD/i)).toBeInTheDocument();
    });
    // Expand compact progress bar inside My Stats first; oversize file (>16 KB) rejected cleanly
    fireEvent.click(screen.getByRole("button", { name: /PROGRESS FILE/i }));
    const fileInput = screen.getByLabelText("Upload progress JSON file");
    const hugeFile = new File(["A".repeat(17000)], "huge.json", { type: "application/json" });
    fireEvent.change(fileInput, { target: { files: [hugeFile] } });
    await waitFor(() => {
      expect(screen.getByText(/File exceeds the 16 KB progress-file limit/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Play SOC Detective/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Quick Demo Jump/i })).toBeInTheDocument();
    });
    expect(screen.queryByText(/PROGRESS FILE/i)).not.toBeInTheDocument();

    // Opening a mission after session expires triggers 401 -> start screen with expiry message
    fireEvent.click(screen.getByText("Numeric Check").closest("button"));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Start as guest/i })).toBeInTheDocument();
      expect(screen.getByText(/expired/i)).toBeInTheDocument();
    });
  });

  it("opens personal player dashboard and plays Game 2 Kali Linux Lab password gate", async () => {
    const missions = makeSampleMissions(1);
    let kaliSolved = false;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url, init = {}) => {
        const p = String(url);
        if (p === "/game/session") return jsonResp({ status: "active" });
        if (p === "/game/missions") return jsonResp({ missions });
        if (p === "/game/progress") return jsonResp(makeProgress(missions, { unlockedLevel: 1 }));
        if (p === "/game/demo-saves") return jsonResp({ notice: "unverified", saves: buildDemoSaves() });
        if (p === "/game/kali/levels") {
          return jsonResp(makeKaliData({ unlockedLevel: kaliSolved ? 2 : 1, completed: kaliSolved }));
        }
        if (p === "/game/kali/terminal") {
          const body = JSON.parse(init.body || "{}");
          if (body.command === "ls -la") {
            return jsonResp({ output: ".welcome  readme.txt", truncated: false, ok: true, cwd: "/home/kali", is_root: false });
          }
          return jsonResp({ output: "Level 2 unlock password: mock-pass-value", truncated: false, ok: true, cwd: "/home/kali", is_root: false });
        }
        if (p === "/game/kali/submit") {
          kaliSolved = true;
          return jsonResp({
            level_id: "kali-01-hidden-dotfile",
            result: "correct",
            xp_earned: 100,
            total_xp: 100,
            stars_earned: 3,
            what_you_learned: "Linux hides dotfiles from plain ls.",
            next_unlocked_level: 2,
          });
        }
        throw new Error(`Unexpected ${p}`);
      })
    );

    const { container } = render(<DetectiveTab />);
    await waitFor(() => {
      expect(screen.getByText(/Rank: Recruit/i)).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: /Play Kali Linux Lab/i })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Play Kali Linux Lab/i }));

    await waitFor(() => {
      expect(screen.getByText(/KALI WARGAME · CAMPAIGN MAP/i)).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: /Continue Level 1/i }));
    const termInput = await screen.findByLabelText("kali@kali:~$");
    fireEvent.change(termInput, { target: { value: "ls -la" } });
    fireEvent.submit(termInput.closest("form"));
    await waitFor(() => {
      expect(container.textContent).toContain(".welcome");
    });

    fireEvent.change(screen.getByLabelText(/Paste Password to Unlock Next Level/i), {
      target: { value: "mock-pass-value" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Unlock Next Level/i }));
    await waitFor(() => {
      expect(container.textContent).toContain("Unlocked! +100 XP");
    });
    // Pop-up reminder appears after solving a level; PROGRESS FILE stays hidden in Kali Lab
    expect(screen.queryByText(/PROGRESS FILE/i)).not.toBeInTheDocument();
    expect(screen.getByRole("dialog", { name: /Save progress reminder/i })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Remind me later/i }));
    expect(screen.queryByRole("dialog", { name: /Save progress reminder/i })).not.toBeInTheDocument();
  });

  it("supports Phase 14 optional AI hints (OFF offline notice, consent notice, guarded inert reply) and See It Live links", async () => {
    const missions = makeSampleMissions(2);
    const setItemSpy = vi.spyOn(Storage.prototype, "setItem");
    let consentAccepted = false;
    let aiAvailable = false;
    let liveUnlocked = false;
    const inspectedLive = [];

    vi.stubGlobal(
      "fetch",
      vi.fn(async (url, init = {}) => {
        const p = String(url);
        if (p === "/game/session") return jsonResp({ status: "active" });
        if (p === "/game/missions") return jsonResp({ missions });
        if (p === `/game/missions/${missions[0].id}`) return jsonResp(missions[0]);
        if (p === `/game/missions/${missions[1].id}`) return jsonResp(missions[1]);
        if (p === "/game/progress") return jsonResp(makeProgress(missions, { unlockedLevel: 2 }));
        if (p === "/game/demo-saves") return jsonResp({ notice: "unverified", saves: buildDemoSaves() });
        if (p === "/game/kali/levels") return jsonResp(makeKaliData());
        if (p === "/game/ai-hint/status") {
          return jsonResp({
            available: aiAvailable,
            provider_label: aiAvailable ? "Google Gemini" : null,
            model: aiAvailable ? "gemini-2.5-flash" : null,
            guest_consent_accepted: consentAccepted,
            per_mission_limit: 10,
            per_mission_per_minute_limit: 3,
            per_session_limit: 40,
            used_in_session: consentAccepted && aiAvailable ? 1 : 0,
            mission_usage: {},
          });
        }
        if (p === "/game/ai-hint/consent") {
          consentAccepted = true;
          return jsonResp({
            guest_consent_accepted: true,
            notice: "AI hints enabled for this guest session only.",
          });
        }
        if (p === "/game/ai-hint") {
          return jsonResp({
            mission_id: missions[0].id,
            ok: true,
            fallback_used: false,
            label: "AI hint (may be wrong)",
            provider_label: "Google Gemini",
            model: "gemini-2.5-flash",
            hint: `Use grep safely — ignored ${XSS_SCRIPT} test.`,
            notice: "AI hint (may be wrong) via Google Gemini (gemini-2.5-flash).",
            used_for_mission: 1,
            remaining_for_mission: 9,
            used_in_session: 1,
            remaining_in_session: 39,
          });
        }
        if (p.endsWith("/live-examples")) {
          if (!liveUnlocked) {
            return jsonResp({
              mission_id: missions[0].id,
              unlocked_for_live: false,
              spoiler_protected: true,
              topic_label: "Live SOC Detection Link Locked",
              detection_types: [],
              mitre_id: null,
              bridge_note: "",
              how_to_try_locally: "",
              notice: "Complete this investigation first to unlock live SOC links.",
              examples: [],
            });
          }
          return jsonResp({
            mission_id: missions[0].id,
            unlocked_for_live: true,
            spoiler_protected: false,
            topic_label: "SSH Brute Force (MITRE T1110)",
            detection_types: ["brute_force"],
            mitre_id: "T1110",
            bridge_note: "Detected on local 127.0.0.1 SSH/HTTP traps.",
            how_to_try_locally: "Submit 3 failed logins.",
            notice: "Sanitized local detections.",
            examples: [
              {
                detection_id: "det-live-1",
                detection_type: "brute_force",
                mitre_id: "T1110",
                mitre_name: "Brute Force",
                mitre_tactic: "Credential Access",
                severity: "high",
                heuristic_score: 0.91,
                event_count: 5,
                created_at_utc: "2026-12-27T08:00:00Z",
                summary: "5 failed SSH attempts detected safely.",
                sanitized_evidence_preview: "[ssh:ssh_login_failed] Failed password [REDACTED_IP]",
              },
            ],
          });
        }
        throw new Error(`Unexpected ${p}`);
      })
    );

    const { container } = render(
      <DetectiveTab
        onOpenLiveDetection={(detId) => inspectedLive.push(detId)}
      />
    );
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Play SOC Detective/i })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: /Play SOC Detective/i }));
    await waitFor(() => {
      expect(screen.getByText("Numeric Check")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText("Numeric Check").closest("button"));

    // 1. When AI is OFF -> shows clear offline static-hints message and zero API key fields
    await waitFor(() => {
      expect(screen.getByText(/Static 3-tier hints above still work offline/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/Complete this investigation first to unlock live SOC links/i)).toBeInTheDocument();

    // 2. Owner enables AI in AI Settings & user returns -> notice gate requires explicit click
    aiAvailable = true;
    liveUnlocked = true;
    fireEvent.click(screen.getByRole("button", { name: /Back to Level Map/i }));
    fireEvent.click(screen.getByText("Numeric Check").closest("button"));

    await waitFor(() => {
      expect(screen.getByText(/may cost the app owner money/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: /Ask AI Coach/i })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /I Understand — Enable AI Hints/i }));
    const questionBox = await screen.findByLabelText(/Ask a concise investigation question/i);
    expect(questionBox).toHaveAttribute("maxLength", "300");

    fireEvent.change(questionBox, { target: { value: "Which grep flag counts failures?" } });
    fireEvent.click(screen.getByRole("button", { name: /Ask AI Coach/i }));

    await waitFor(() => {
      expect(screen.getAllByText(/AI hint \(may be wrong\)/i).length).toBeGreaterThanOrEqual(1);
    });
    expect(container.querySelector("script")).toBeNull();
    expect(container.textContent).toContain("Google Gemini");
    expect(setItemSpy).not.toHaveBeenCalled();

    // 3. See It Live unlocked card links directly to Inspect Live Detection
    fireEvent.click(screen.getByRole("button", { name: /Inspect Live Detection/i }));
    expect(inspectedLive).toEqual(["det-live-1"]);
  });

  it("renders all Phase 15 XSS payloads (svg, javascript:, entities, long text) as inert text across every Detective surface", async () => {
    const svgXss = '<svg onload="alert(1)"></svg>';
    const jsLink = "javascript:alert(1)";
    const entities = "&lt;script&gt;alert(2)&lt;/script&gt;";
    const longStr = "L".repeat(600);
    const xssMission = {
      ...makeSampleMissions(1)[0],
      title: `Case ${svgXss} ${jsLink}`,
      story: `Story ${XSS_SCRIPT} ${XSS_IMG} ${entities}`,
      task: `Task ${svgXss} ${longStr}`,
    };

    vi.stubGlobal(
      "fetch",
      vi.fn(async (url) => {
        const p = String(url);
        if (p === "/game/session") return jsonResp({ status: "active" });
        if (p === "/game/missions") return jsonResp({ missions: [xssMission] });
        if (p === `/game/missions/${xssMission.id}`) return jsonResp(xssMission);
        if (p === "/game/progress") {
          return jsonResp(
            makeProgress([xssMission], {
              unlockedLevel: 1,
              revealedHints: {
                [xssMission.id]: [{ tier: 1, text: `Hint ${svgXss} ${jsLink}` }],
              },
            })
          );
        }
        if (p === "/game/demo-saves") return jsonResp({ notice: "unverified", saves: buildDemoSaves() });
        if (p === "/game/kali/levels") return jsonResp(makeKaliData());
        if (p === "/game/terminal") {
          return jsonResp({ output: `${XSS_SCRIPT} ${svgXss} ${jsLink}`, truncated: false, ok: true });
        }
        if (p === "/game/ai-hint/status") {
          return jsonResp({
            available: true,
            provider_label: "OpenAI",
            model: "gpt-4o-mini",
            guest_consent_accepted: true,
            per_mission_limit: 10,
            per_mission_per_minute_limit: 3,
            per_session_limit: 40,
            used_in_session: 0,
            mission_usage: {},
          });
        }
        if (p === "/game/ai-hint") {
          return jsonResp({
            mission_id: xssMission.id,
            ok: true,
            fallback_used: false,
            label: "AI hint (may be wrong)",
            provider_label: "OpenAI",
            model: "gpt-4o-mini",
            hint: `Reply ${XSS_IMG} ${svgXss} ${entities}`,
            notice: `Notice ${jsLink}`,
            used_for_mission: 1,
            remaining_for_mission: 9,
            used_in_session: 1,
            remaining_in_session: 39,
          });
        }
        if (p === "/game/import") {
          return jsonResp({
            status: "imported",
            verification_status: "unverified",
            imported_levels_count: 1,
            skipped_verified_count: 0,
            unverified_unlocked_level: 1,
            effective_unlocked_level: 1,
            verified_total_xp: 0,
            unverified_total_xp: 100,
            notice: `Import ${svgXss} ${XSS_IMG}`,
          });
        }
        if (p.endsWith("/live-examples")) {
          return jsonResp({
            mission_id: xssMission.id,
            unlocked_for_live: true,
            spoiler_protected: false,
            topic_label: `Live ${svgXss}`,
            detection_types: ["brute_force"],
            mitre_id: "T1110",
            bridge_note: `Bridge ${jsLink}`,
            how_to_try_locally: "Run local lab.",
            notice: "Sanitized",
            examples: [],
          });
        }
        throw new Error(`Unexpected ${p}`);
      })
    );

    const { container } = render(<DetectiveTab />);
    // Trigger XSS in uploaded filename inside My Stats PROGRESS FILE
    fireEvent.click(await screen.findByRole("button", { name: /PROGRESS FILE/i }));
    const fileInput = screen.getByLabelText("Upload progress JSON file");
    const evilNameFile = new File(
      [JSON.stringify({ format_version: 1, game_id: "baitscribe-soc-detective", total_xp: 0, levels: [] })],
      `${svgXss}.json`,
      { type: "application/json" }
    );
    fireEvent.change(fileInput, { target: { files: [evilNameFile] } });
    await waitFor(() => {
      expect(container.textContent).toContain("UNVERIFIED");
    });

    // Open mission & run terminal + AI hint
    fireEvent.click(screen.getByRole("button", { name: /Play SOC Detective/i }));
    await waitFor(() => {
      expect(screen.getByText(/Case <svg/i)).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText(/Case <svg/i).closest("button"));
    const termInput = await screen.findByLabelText(/detective@lab:~\/lab\$/i);
    fireEvent.change(termInput, { target: { value: "ls" } });
    fireEvent.submit(termInput.closest("form"));
    await waitFor(() => {
      expect(container.textContent).toContain("<script>alert(1)</script>");
    });
    const qBox = await screen.findByLabelText(/Ask a concise investigation question/i);
    fireEvent.change(qBox, { target: { value: "help" } });
    fireEvent.click(screen.getByRole("button", { name: /Ask AI Coach/i }));
    await waitFor(() => {
      expect(container.textContent).toContain("Reply <img src=");
    });

    // Assert zero injected HTML elements or javascript: links exist anywhere in the DOM
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("svg[onload]")).toBeNull();
    expect(container.querySelector('a[href^="javascript:"]')).toBeNull();
  });
});
