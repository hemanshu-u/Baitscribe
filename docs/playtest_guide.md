# BaitScribe — Playtest Guide (3–5 Testers)

Thank you for testing **BaitScribe SOC Detective**! This session takes about **15–25 minutes** and helps us spot confusing wording, unclear tasks, and bugs.

> **Playtest Status: Not Done Yet.** No human playtest results have been submitted or recorded yet — do **not** treat the blank tracking table below as completed results.  
> **Important Note on Results:** Once completed, feedback from **3 to 5 testers** is meant for finding usability bugs and unclear wording — it is **not** a statistically significant study.

---

## 1. Quick Setup (Under 5 Minutes)

1. Open a terminal inside the BaitScribe folder and run:
   ```powershell
   .\start_windows.ps1
   ```
   *(If you already ran setup earlier, this launches the local honeypot lab and dashboard on `127.0.0.1:8000`.)*
2. Open your browser to **`http://127.0.0.1:8000`**.
3. Click the **Detective** tab in the top navigation bar.
4. *(Optional, lab owner only)* If you want testers to try the **AI Coach**, configure your own key under **AI Settings** before inviting testers. Leave it **off** to test the offline default experience.

---

## 2. Tester Task List

Please complete these tasks in order without asking for hints from the organizer first:

1. **Start as guest:** Read the privacy notice and click **Start as guest**. Confirm you land on **My Stats**.
2. **Play SOC Detective Levels 1–3:** Open **SOC Detective**, solve Levels 1, 2, and 3 using the inline virtual terminal.
3. **Use one static hint:** On Level 3 (or any tricky level), click **Reveal Hint (Tier 1)** and note whether the hint helped without giving away the answer.
4. **Try the Optional AI Coach *(if configured by the owner)*:** Read the cost/privacy notice, click **I Understand — Enable AI Hints**, ask one question (`<=300` chars), and check whether the reply was clear and clearly labeled **`AI hint (may be wrong)`**. *(If AI is off, verify the UI clearly tells you static hints still work offline.)*
5. **Download & reload progress:** Go to **My Stats** → open **PROGRESS FILE** → click **Download progress** → click **Erase my data** → confirm → click **Load progress file** on the start screen and verify Levels 1–3 return marked **`UNVERIFIED`**.
6. **Sample Act III & Act V:** Open **Quick Demo Jump** on the SOC Detective map, jump to **Act III → L21** and finish one Act III level, then jump to **Act V → L41** (or L44/L45) and finish one Act V level.
7. *(Optional)* Glance at **Kali Linux Lab** Level 1 (`ls -la` → `cat .welcome`) and note how the experience felt compared to SOC Detective.

---

## 3. Tester Feedback Form Template

Copy and fill one copy per tester:

```text
Tester # / Pseudonym (no real email needed): __________
Prior cybersecurity / CLI experience (1=beginner, 5=experienced): ___ / 5
Was AI Coach configured?  [ ] Yes   [ ] No (Offline default)

1. Overall Rating (1 = frustrating, 5 = awesome): ___ / 5
2. Time to set up and start Level 1: ___ minutes
3. Most confusing wording or UI label:
   ___________________________________________________________________
4. Any level that felt wrong, unfair, or unclear (include level #):
   ___________________________________________________________________
5. Bugs, broken buttons, or terminal surprises (steps to reproduce):
   ___________________________________________________________________
6. Did "UNVERIFIED" progress restore make sense?  [ ] Yes  [ ] Unclear
   Notes: ____________________________________________________________
7. One thing you would keep / one thing you would change first:
   Keep:   ___________________________________________________________
   Change: ___________________________________________________________
```

---

## 4. Per-Level Playtest Tracking Table

Record observations across your 3–5 testers below. *(Small sample — qualitative bug-finding only, not statistics.)*

| Level | Title / Focus | Testers Finished (of N) | Avg Hints Used | Avg Wrong Attempts | Avg Time (min) | Notes / Where Testers Got Stuck |
|---|---|---:|---:|---:|---:|---|
| **L1** | Meet the Logs (SSH failures) | `___ / ___` | `___` | `___` | `___` | |
| **L2** | Earliest Contact (`head`) | `___ / ___` | `___` | `___` | `___` | |
| **L3** | Latest Access (`tail`) | `___ / ___` | `___` | `___` | `___` | |
| **Act III** | Level `___` (Web/SQLi/IMDS) | `___ / ___` | `___` | `___` | `___` | |
| **Act V** | Level `___` (Forensics/Verdict) | `___ / ___` | `___` | `___` | `___` | |
| **Kali L1** | *(Optional)* Hidden Note in Home | `___ / ___` | `___` | `___` | `___` | |
