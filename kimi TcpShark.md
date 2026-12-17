# kimi TcpShark — project log

## 1. About

- **Mission (from Goodline management):** shorten the diagnostic process and raise its quality for all support staff. Today's reality: dozens of scattered tools and links, hard to get onto a subscriber's PC, one real diagnostic call takes 30–50 minutes.
- **The product:** a standalone "chimera" app — everything needed for network diagnostics from a subscriber's device, in one place. Staff connect to the subscriber's PC remotely and run it there.
- **Base:** TcpShark v1.2, built by Danil's colleague (the partner). Full source (`tcpshark.py`, 2 335 lines, Python 3.13, stdlib only: tkinter + ctypes, Npcap via raw libpcap API, PyInstaller onefile exe) already in hand at `C:\LLM\Goodline\App\TcpShark_v1.2_full\`.
- **Core design principle (Danil's words):** don't ask "what tools do we use" — ask "what problem must be diagnosed, and what is the best tool for that". Symptoms in, right checks out. Users are second-line technical specialists with very different skill levels.
- **Project root:** `C:\LLM\Goodline\TcpShark\` (SSD; builds and venv live here).
- Base project card: `C:\LLM\Base\projects\tcpshark.md`.

## 2. Decisions

- **D1 (2026-11-25):** Build on TcpShark, never from zero. Direction: modular project (stdlib + tkinter only, one exe via PyInstaller) — refactoring session at start, colleague's engine and the ISSUES.md traps list preserved. (Danil confirmed "build on the base", modular detail shown, not objected.)
- **D2 (2026-11-25, revised 2026-11-28):** Two versions. **Office version** for consultants' own work PCs — must work WITHOUT admin privileges (everything except packet capture). **Subscriber version** on the user's PC via remote access — admin allowed, full power including Npcap dumps. One codebase, capability-gated via `is_admin()`.
- **D7 (2026-11-28):** Main screen = tool tabs, NOT a wizard. Danil's explicit choice. The app stays toolbox-shaped; smarts live inside the tools, not in a guided front-end.
- **D8 (2026-11-28):** Partner's ideas list is dropped — workload fully on Danil + Kimi. Stop asking for it. Idea parking lot keeps only what's already in it.
- **D9 (2026-11-28, from the call autopsy):** The three real time-sinks: (1) downloading/configuring tools on the subscriber PC, (2) checking the subscriber device for interference (VPNs, system proxy, manual DNS, DPI-bypass tools, etc.), (3) finding a game server's IP without Wireshark expertise. Output must serve two ends: consultant fixes subscriber-side issues himself (disable proxy/VPN, reset adapter) OR escalates to sysadmins.
- **D10 (2026-11-28):** Escalation package content (Danil, explicit): sysadmins do NOT want subscriber device profiles — they want **dumps, logs, iperf3/WinMTR results**. Package = selected pcap dumps + trace reports (txt/csv) + iperf log + environment report. No PC-info section. Screenshots stay manual if ever needed (text reports are more useful anyway).
- **D11 (2026-11-28):** Environment check must also detect **DPI-bypass tools** (Danil's screenshot list: GoodbyeDPI, ByeDPI/ByeByeDPI, Zapret / Zapret-Zen, PowerTunnel) and **Cloudflare WARP** in the VPN list — these modify traffic and break things in non-obvious ways. Plus a **block/ban detection** angle: signals that a resource is being filtered (DNS answer differs from public resolvers, TCP 443 passes but TLS dies, blockpage HTTP) shown as short marker lines in site check — no big auto-verdict. **Office version** for consultants' own work PCs — must work WITHOUT admin privileges (everything except packet capture: connection table, ICMP, TCP/TLS/HTTP checks, DNS). **Subscriber version** run on the user's PC via remote access — admin privileges allowed, full power including Npcap dumps. One codebase, capability-gated features (is_admin() already exists). Supersedes the earlier "subscriber one-button mode at the very end" phasing.
- **D3 (2026-11-25, revised 2026-11-26):** GitHub repo created after all: **https://github.com/IGisanoI/tcpshark (PRIVATE)**. Danil asked for it; sources only (build artifacts gitignored). If the repo ever goes public, scrub the internal iperf server IP first.
- **D4 (2026-11-25):** Naming postponed — "TcpShark" stands until the shape is visible.
- **D5 (2026-11-25):** No integration with internal Goodline software (cameras/IPTV/smart-home checkers). Standalone network diagnostics only. Revisit much later, if ever.
- **D6 (2026-11-25):** Admin rights: nice-to-have, not a hard requirement. Outcome (faster + better diagnostics) beats form.
- **D12 (2026-11-29):** OBS/streaming work is ON HOLD. Danil is at work and can set up a real OBS test only in about 3–4 days. The v1.5.0 mechanics remain, but no more streaming features until field evidence arrives.
- **D13 (2026-11-29):** The subscriber one-button version is DROPPED, not deferred. The current staff toolbox remains. Any future simplified/subscriber workflow must be redesigned from actual needs, not inherited from this old idea.
- **D14 (2026-11-29):** Next priority is reliability and diagnostic quality across the existing staff product. New features must be driven by call evidence; no feature-count growth for its own sake.
- **D15 (2026-11-29):** No new IPv6 work. Danil confirmed it is not used in the Goodline network and the effort has no payoff. Remove IPv6 from analyzer/name-capture plans; leave the existing partial parser untouched. New diagnostics target IPv4 workflows.
- **D16 (2026-11-29):** No HTTP/pcap correlation. HTTPS hides HTTP status/content; live site checks own HTTP errors such as 502. Analyzer reports only observed pcap evidence and never invents names for no-SNI mid-stream connections.
- **D17 (2026-12-03):** Phase B scope approved. First strengthen out-of-order/mid-stream/retransmission handling and TCP reassembly for split/coalesced TLS ClientHello. Then add bidirectional data→ACK latency (median/p95/max/sample count), retransmission rates with denominators, and one capture-wide 5-second timeline (throughput/retrans/RST/FIN). Keep top-8/show-all/site-IP filtering and short factual Russian reports; no auto-verdicts or graphs. Add Copy/Save report for the currently displayed text in the same release. Quality has priority; no fixed deadline. Full implementation starts in the next chat.
- **D18 (2026-12-04):** OBS diagnostics are DROPPED completely, not on hold. Remove the tab, OBS-only helper module, separate plans and tests. Historical records remain as history. Normal process capture/tracing/iperf must not break. Supersedes D12.
- **D19 (2026-12-04):** Website/DNS reliability option approved for all real cases: site unavailable, slow, subscriber-only or block/filter signals. Full HTTP/HTTPS URLs (path/query) are supported; unusual ports stay in server check. Test all returned IPv4, use correct Host/SNI, show redirect/final URL and first-response timing. Keep short factual reports, no auto-verdicts. Add DNS error states/adapter labels, Stop/Copy/Save, and latest website/server/DNS reports in escalation. No IPv6 expansion or browser emulation.
- **D20 (2026-12-04):** Publish the full v1.11.0 working source and Russian README on GitHub `main`; create tag `v1.11.0` as a PRE-RELEASE with only the verified ZIP asset and SHA-256. Keep the repository private and do not change collaborators. The office/subscriber field comparison remains open.
- **D21 (2026-12-17):** Remove the built-in iperf server. The user enters an IP or hostname on every app launch; do not save it in the registry or files. Port 5201 stays fixed. Traceroute keeps silent trailing TTLs through 30 unless the destination answers, and silent hops continue receiving statistics probes.
- **D22 (2026-12-17):** Prepare the existing private GitHub repository for public access by replacing its online history with one clean v1.12.0 commit and replacing old tags/releases. Keep a private local backup. Do not change repository visibility to public without a separate final approval after verification. Verification found that GitHub still serves an unreferenced old commit by its exact SHA; force-push and tag deletion do not purge it. Public access remains blocked until GitHub purges old objects or the repository is recreated.
- **D23 (2026-12-18):** Danil chose repository deletion and recreation under the same `tcpshark` name after the old commit survived the history rewrite. Preserve the private mirror, clean source and verified v1.12.0 ZIP locally. Recreate the repository as PRIVATE, restore only the clean source/release, and verify the old commit is unavailable. Public visibility still requires separate approval.
- **D24 (2026-12-18):** Danil explicitly approved public visibility after the recreated private repository passed old-SHA 404, clean-ref and release-hash verification. Change only visibility; no further application changes belong to this step.
- **D25 (2026-12-18):** Fix scaling with a 1000×500 minimum window, unchanged 1100×600 default, and environment actions packed below the expanding report. Strengthen the layout audit to cover minimum enforcement, labels, nested controls, tab strip and bottom bar. Publish a normal public v1.12.1 release without history rewriting.
- **D26 (2026-12-18):** DNS Note gets a 280 px initial width and `stretch=True`, so the full common CDN note fits at the 1000×500 minimum and receives extra space on resize. Add a real Tk text-width regression and publish a normal public v1.12.2 release.

## 3. History

### Session 1 (2026-11-25, night)
- Reviewed the whole archive: all 5 docs + full 2 335-line source. Verdict: solid engineering; documented findings in chat (missing analyzer scripts, `on_close` dead-code bug, doc drift — ARCHITECTURE.md says 3 tabs, there are 5; HTTP-step SNI nuance).
- Mission and scope discussed; D1–D6 logged.
- Waiting on Danil: analyzer scripts + "latest source?" confirmation + partner's full ideas list (comes later today; partner asleep).

### Session 2 (2026-11-26, day)
- Partner confirmed: the v1.2 archive was EVERYTHING. Analyzer scripts (`analyze_any.py` etc.) are gone for good — "Разобрать дамп" logic will be rewritten from scratch inside the package. Danil: "work with what's there, refactoring go-ahead, everything in top-notch shape."
- **Phase 1 done.** Source split into a package, byte-exact (slicer kept for the record: `tools/split_source.py`): `config.py`, `npcap.py`, `packet.py`, `capture.py`, `trace.py`, `conntab.py`, `app.py` (GUI). `import tcpshark` still works for old-style tests. Fixed the real `on_close` bug (dead `os.remove` of the counter-capture path, misplaced under the iperf branch).
- Build pipeline: `build.py`, one command → `dist\TcpShark.exe` (PyInstaller onefile, built with Danil's Python 3.15 + PyInstaller 6.22) + `dist\TcpShark_v1.2.0.zip` (exe + package\README.txt). Verified: exe starts, stays alive, terminates cleanly; during the test run it even auto-downloaded iperf3 next to itself (self-setup works).
- Tests: `tests\smoke_test.py` — 13 headless checks, all PASS (imports, Npcap present, packet/SNI/DNS parsing, connection table, process BPF, loopback ICMP, tracer target filter, live DNS query, site-check worker on loopback, report builder, window lifecycle).
- Docs updated to reality: ARCHITECTURE.md (package layout, 5 tabs), TESTING.md (build.py + smoke test), CONTEXT.md (new location, analyzer scripts gone, TcpSharkNew naming warning scoped to the old machine).
- Small decisions made (Mila): module names as in ARCHITECTURE.md; exe named `TcpShark.exe` (the old lock problem was machine-specific); version const 1.2.0 in config.py; `dist\iperf3\` test artifact left in place (re-downloadable).

### Session 3 (2026-11-28, evening)
- The vision finally landed: Danil's call autopsy defined the product (D7–D11).
  Main screen = tabs (no wizard); partner's ideas list dropped; two versions
  confirmed (office = no admin, subscriber = admin allowed); sysadmins want
  dumps/logs/results, not PC profiles; DPI-bypass tools list from his
  screenshot (GoodbyeDPI/ByeDPI/Zapret/PowerTunnel) + Cloudflare WARP.
- **Phase 2 built and verified (v1.3.0).** New `environ.py` + tab «Среда ПК»:
  one-button environment scan (VPN/proxy processes, DPI-bypass tools, system
  proxy incl. PAC, manual-vs-DHCP DNS per adapter with names, hosts entries,
  tunnel adapters with IPv4). Fix buttons with confirms: disable system proxy
  (HKCU + WinINet refresh), flush DNS, adapter reset (admin, loud remote-drop
  warning). Escalation zip: environment report + iperf log + open trace
  reports + user-picked pcap/file attachments, no PC profile. Site check now
  prints short block-signal markers (DNS-block / SNI-filter / DNS-mismatch /
  HTTP 403-451) via `environ.block_signals` — still no big auto-verdict.
- Verified: 24/24 smoke checks green; v1.3.0 exe built (12.4 MB) and
  launch-tested. Environment find: `ipconfig /flushdns` needs admin on some
  builds — now detected and reported clearly instead of a silent failure.
- Patch record: `tools/patch_phase2.py` (14 asserted replacements in app.py).

### Session 3b (2026-11-28, late) — first live field test: ExitLag
- Danil's own PC, read-only tests only (he was connected remotely; no settings
  touched). ExitLag installed and running.
- ExitLag discovered live: processes `ExitLag.exe` + `ExitLagPmService.exe`,
  **no TUN adapter, no system proxy, no WinDivert service** — per-app routing
  is invisible to adapter/proxy scans. v1.3.0 missed it → v1.3.1 detects it.
- Real bug found and fixed: adapter GUID↔name mapping never matched
  (braces not stripped on lookup). Also switched to `Get-NetAdapter
  -IncludeHidden` for virtual adapters.
- wintun kernel driver present on Danil's PC (installed 2021, owner unknown);
  one hidden adapter holds static DNS `100.64.0.1, 8.8.4.4` (CGNAT-range DNS —
  likely tunnel-software leftover, unidentified, not flagged as malicious).
- 24/24 smoke checks green; v1.3.1 exe built and launch-verified.

### Session 3c (2026-11-29, night) — dump test: a split regression found live
- Danil's screenshot: "Npcap: OK" but dumping said "Npcap не установлен".
  Cause (introduced by MY package split): app.py/capture.py imported WPCAP
  by value; load_wpcap() updates only npcap.WPCAP after import time. Fixed
  v1.3.2: live `npcap.WPCAP` reads at use time + regression checks (26
  smoke checks green). Lesson recorded: mutable module globals must never
  be imported by value across the package.
- Elevated launches from the agent process silently never ran (UAC never
  approved/visible). Danil's verdict: investigate another time. Workaround
  used: he runs the app as admin himself (the app's own relaunch button).
- tools/analyze_dump.py: offline pcap analyzer prototype (streams, top
  talkers with SNI/DNS names, retrans/RST/FIN, stalled TLS). Waiting for
  the first real GUI-made dump from Danil.
- **v1.3.3 field-test fixes:** Brave was hidden by the internet-only filter
  because its active connections end at `127.0.0.1:52197`, a local relay.
  The filter stays correct; a warning now names hidden processes and the
  relay endpoint, and tells the user to disable the filter / check «Среда ПК».
  The expanding packet view pushed the bottom controls off-screen. The first
  v1.3.3 fix was insufficient: `side="bottom"` still packed the bar AFTER the
  notebook. v1.3.4 packs fixed outer bars before the expanding notebook. Added
  pack-order and short-window geometry regressions (33 checks total, all PASS);
  v1.3.4 exe built (12.4 MB) and launch-tested.
- First GUI pcap `dump_brave.exe_20261129_022152.pcap` found and analyzed:
  24 bytes (header only), 0 packets/streams. Analyzer works but there is no
  traffic to assess; next test must generate browser traffic while capturing.
- **v1.3.5 capture-engine fix:** `capture.py` used `pcap_pkthdr` without importing
  it after the package split. Every pump died with NameError before its first
  packet; the GUI still looked active. Imported the class and added a pump
  execution regression with a fake Npcap error return (34 checks, all PASS).
  Built and launch-tested. Real packet capture still needs Danil's field test.
- **First successful real dump:** `dump_brave.exe_20261129_024236.pcap`, 1.3 MB,
  1,910 packets, 29 TCP streams, 44 seconds. Analyzer reports 156 retransmits,
  4 RST, and 2 ClientHello streams to www.youtube.com with no later data.
  These are diagnostic signals, not yet a final network verdict.
- Fixed SNI extension parsing (the two-byte server_name_list length and name
  type were skipped incorrectly); smoke test now uses a standards-shaped SNI
  extension. Real pcap re-analysis prints clean `www.youtube.com`.
- **v1.4.0: dump analyzer integrated.** New `dump_analysis.py`: client/server
  roles from SYN (bounded port fallback for mid-stream captures), upload/download
  payload and retrans counts, exact multi-adapter duplicate suppression (1 ms),
  direction-aware server response after ClientHello, DNS/SNI labels, connect time.
  GUI button «Разобрать дамп» opens a pcap and shows the report in a new window;
  CLI `tools/analyze_dump.py` remains. Real dump now reports 103 repeated payload
  segments (↑12 ↓91), 4 RST, same 2 unanswered YouTube TLS handshakes. No exact
  duplicate frames found. 39 checks green; exe built (12.4 MB) + launch-tested.
  Danil confirmed the packaged report window displays correctly.
- **v1.5.0: server checks + OBS streaming diagnostics.** `servercheck.py`:
  DNS/ICMP/repeated TCP/optional TLS, explicit failure stage, no admin. Controls
  added to site diagnostics. New «Трансляции OBS» tab: detects active obs64/obs
  connections (RTMP 1935 first), timed 5–600 s process capture during live stream,
  simultaneous continuous tracer to ingest IP, optional expected bitrate,
  upload/retrans/RST/FIN + trace report saved as txt beside pcap. No settings
  changes. Report explicitly warns that isolated intermediate-hop ICMP loss is
  not proof of router failure. Mechanics verified with local TCP success/failure,
  real Brave pcap and OBS helper/report tests; no real OBS incident available yet.
  45 checks green; exe built (12.5 MB) + launch-tested.

### Session 4 (2026-11-29, morning) — Phase A reliability, v1.6.0
- Danil removed all future IPv6 work (D15); existing partial parsing stays as-is.
- `CaptureThread` now has explicit states, errors/warnings and callbacks. Open,
  compile, setfilter, read, write, callback and unexpected pump failures cannot
  kill a worker silently. Handles/files close in `finally`; packet counting and
  the device cache are locked. The package-level WPCAP export is live, not stale.
- Manual, background counter and existing OBS captures report errors to the GUI.
  The bottom area shows dump path, packet count and warnings; failed or zero-packet
  captures no longer get a blind “file saved” message. Status wraps on short windows.
- Added admin-only read-only Npcap self-test: device list, open, DLT, compile,
  setfilter, one read (up to 1 s), clean close, scrollable report; no settings changes.
- Regression suite now covers a synthetic packet through the real pump and pcap
  write/read, induced open/read/write/callback failures, GUI/background propagation,
  fake self-test success/read/compile failures and adapter cleanup. Background
  warm-up is patched before App creation, so no hidden thread traceback is accepted.
- `tests/layout_audit.py`: all 7 tabs fit at 1100×500 and 900×500.
  `tests/package_audit.py`: packaged launch + real screenshot + ZIP integrity/content.
- v1.6.0 EXE/ZIP built. Packaged main window and self-test report visually checked.
  Real non-admin refusal is clear. REAL ADMIN open/read and live capture remain
  Danil's field gate; this agent session was not elevated.

### Session 5 (2026-11-29) — field gate passed, analyzer visibility v1.7.0
- **Phase A FIELD GATE PASSED.** Danil's admin run showed Npcap self-test success
  and produced `dist\dumps\dump_brave.exe_20261129_063632.pcap`: 9.8 MB,
  11,133 packets, 41 streams, 54 seconds. Path/count/report are real and verified.
- Goodline incident: the browser saw HTTP 502, while the small TLS stream
  `192.168.50.45:62824 -> 185.71.64.171:443` was merely hidden below the top 8.
  No handshake/SNI was captured, so the analyzer correctly had no domain label.
  The exact URL and homepage later returned 200 directly. HTTPS hides HTTP 502
  from pcap analysis; a later runtime-proxy curl timeout was not a user fault.
- **D16: no HTTP/pcap correlation.** A 502 belongs to the existing live site
  check/escalation workflow. Analyzer work is limited to all-streams/site-IP
  visibility. No IPv6 expansion (D15), no OBS changes, no invented domain names.
- **v1.7.0:** default report stays top 8. «Показать все» lists every stream;
  «Сайт/IP» searches all cached streams by SNI, DNS name, client/server IP and
  port. Filtering never rereads the pcap and shows `shown / total` counts. Small
  matching streams keep the same payload/retrans/RST/FIN/connect evidence.
- Regressions put a small target outside the default top 8, then find it by
  case-insensitive DNS name and IP and via show-all. All 64 smoke checks passed
  with no background traceback; seven-tab layout passed at both short sizes.
- Real Goodline pcap check: default hides the target, IP filter shows exactly
  `1 / 41`, show-all shows `41 / 41`; report screenshot visually inspected.
- `dist\TcpShark_v1.7.0.zip` = 11,125,013 bytes; internal new EXE = 11,404,698
  bytes. ZIP integrity/content and packaged launch/screenshot passed. Two elevated
  old app processes locked `dist\TcpShark.exe`, so PyInstaller built to an App
  staging folder; `package\TcpShark.exe` and the ZIP contain the new build.

### Session 6 (2026-12-03) — Phase B plan approved, implementation deferred
- Reviewed the real v1.7.0 `dump_analysis.py`, report GUI and analyzer smoke tests.
- Danil chose robustness + metrics + timeline (not metrics-only or one oversized
  all-Phase-B release), one capture-wide timeline, 5-second buckets, and Copy/Save
  report actions in the same release. Quality has priority; no fixed deadline.
- Approved implementation order: packet handling → latency/rates → timeline →
  report actions → synthetic/real/package/field verification. D17 records the scope.
- No application code, tests, build or release changed in this session. Full-scale
  revisions intentionally start in the next chat from the handoff below.

### Session 7 (2026-12-03) — Phase B implemented in the App working copy, v1.8.0
- Plan re-checked against the copied live v1.7.0 source; 64 baseline checks passed.
  All work stayed in `C:\LLM\Goodline\App\TcpShark\`; the canonical project root
  was not edited in this session.
- Rebuilt analyzer packet handling: non-overlap sequence ranges catch partial and
  exact retransmissions without marking out-of-order new data. Payload-segment
  denominators and percentages are shown per direction. TLS ClientHello is found
  only after complete TCP/TLS reassembly, including split/coalesced/out-of-order
  and mid-stream cases. Existing top-8/show-all/filter behavior is preserved.
- Added bidirectional data→ACK median/p95/max/n using first-send timestamps;
  connect time remains separate. Added one capture-wide 5-second TCP timeline
  with throughput/retrans/RST/FIN and real final partial-window duration.
- Added Copy/Save actions for the exact currently displayed report, including
  filters. Save uses `<pcap-stem>_report.txt` and UTF-8 with BOM. Timeline labels
  show actual final ranges such as `50–53.9 с`; no graphs or auto-verdicts.
- Verification: 76 smoke checks PASS; both real Brave captures PASS (1,910/29
  and 11,133/41); seven-tab layout PASS at 1100×500 and 900×500. Packaged v1.8.0
  report opened through its real GUI, buttons fit, IP filter shows exactly 1/41.
  EXE = 11,412,073 bytes; ZIP = 11,132,801 bytes. ZIP launch/integrity/content
  and real screenshots PASS.
- Fixed a test-tool bug found during visual review: screen grab caught Steam and
  then YouTube instead of TcpShark. `package_audit.py` now uses PrintWindow on
  the packaged HWND; the resulting screenshot was opened and visually verified.
- `dist\TcpShark_v1.8.0.zip` is ready for Danil's admin field test. Phase B is
  code/package complete but NOT called field-finished until that test passes.
  No commit/push was made in this working copy.

### Session 8 (2026-12-03) — field review, iperf UX and WinMTR comparison, v1.9.0
- Danil reported iperf output arriving only at exit, no Clear and no direct Save.
  He supplied sequential TcpShark/WinMTR Twitch screenshots and a 589 MB Brave
  capture with ExitLag enabled. Option 1 (both iperf + traceroute fixes) approved;
  exact plan and risks confirmed with OK. Work remained in the App working copy.
- ExitLag capture: 154,107 packets, 75 streams, 1,135 seconds. ALL 75 TCP streams
  are loopback; main local relay `127.0.0.1:64717 -> 127.0.0.1:63154` carried
  515.33 MB up, total 604.08 MB up / 2.60 MB down. No external ExitLag server flow
  exists in this Brave capture. Loopback retransmissions are not ISP evidence.
  Next external-path capture must target ExitLag.exe itself.
- WinMTR source comparison found different test conditions: WinMTR = 64 bytes,
  1 s, 5 s timeout, DF; old TcpShark stats = 14 bytes, ~0.9 s, 900 ms, no DF.
  Loss arithmetic matches; no counting bug found. Old sequential runs also sampled
  different network time. Intermediate hop-4 loss without later-hop loss is not
  proof of forwarding loss. TcpShark also dropped silent hop 3 from the table.
- iperf: added `--forceflush`, 10 s test → 2 s interval (10 s maximum), live
  elapsed/remaining counter across both phases, Clear and Save visible UTF-8 log.
  Real pipe forensics found that text iteration/readline still held flushed output;
  production now uses raw `os.read()` chunks and line splitting. A 60-stream iperf
  may spend about 4 s opening connections, so live audit samples midway, not at 3.5 s.
- Tracer stats now use 64-byte / 1 s / 5 s / DF probes; reports record settings.
  Silent TTLs between known hops stay visible; duplicate router replies stay deduped.
- Verification evidence: 86 smoke checks PASS. Real 10 s / 60-stream iperf showed
  interval output before exit, moving countdown and 84.3 Mbps receiver summary.
  Live 15 s Twitch trace showed hop 3 `Нет ответа` 100%, destination 0% loss,
  and no worker error. Layout/package verification follows in the final build.
- Test harness lesson: background Tk after-callbacks did not run under the audit's
  manual `update()` loop; the real audit uses `mainloop()`. Production was not
  changed for that harness artifact. Field comparison must run both tools together.

### Session 9 (2026-12-03) — one-second console-like iperf, v1.9.1
- Danil confirmed the traceroute route now lines up, asked whether iperf needs admin,
  and reported delayed blocks plus 60 s transfer taking about 65 s. Answer: client
  iperf3 on TCP 5201 needs NO admin; only Npcap capture does. `-t60` excludes setup
  and teardown, which explain the extra seconds with 60 connections.
- Approved option 1: `-i1 --forceflush` for every test, one Tk callback per raw
  chunk instead of one per stream row, full visible log/Save preserved, and
  `завершение соединений…` after zero until process exit. Help documents that
  duration covers transfer, not connection setup/cleanup.
- Regressions added for `-i1`, multi-line raw-chunk batching, partial-line tail and
  cleanup status. 88 smoke checks PASS. Real 10 s / 60-stream audit PASS: one-second
  rows before exit, moving countdown, 85.9 Mbps receiver summary. Audit accepts
  real iperf interval edges such as 1.01–2.00 instead of demanding ideal timestamps.
- v1.9.1 build, seven-tab layout, direct packaged screenshot and ZIP integrity PASS.
  Final packaged iperf attempt reached the service but got `Connection reset by peer`;
  one retry did not produce a clean run. No TcpShark/iperf process left running.
  Final packaged field check remains OPEN until Danil runs it when the server is
  available. This server error is not claimed as a successful visual test.
- Canonical root and GitHub remain untouched; no commit/push.

### Session 10 (2026-12-03) — Danil selects compact 60-second iperf reports, v1.9.2
- After trying one-second output, Danil explicitly requested `-i60`. Only the report
  interval changed; raw reads, chunk batching, countdown, cleanup state, Clear/Save
  and final logs stay. Help/README now promise 60-second blocks, not one-second lines.
- Smoke regression updated to require `-i60`: 88 checks PASS. Live audit now checks
  startup text before exit plus final receiver summary, not removed interval rows.
  Real 10 s / 60-stream run PASS; receiver 85.6 Mbps. Layout, build, direct packaged
  screenshot and ZIP integrity PASS. No new packaged field run was needed for this
  interval-only preference change. Canonical root/GitHub untouched; no commit/push.

### Session 11 (2026-12-03) — ExitLag process capture exposes padding bug, v1.9.3
- Danil supplied `dump_ExitLag.exe_20261203_114641.pcap`: 1.4 MB, 7,329 packets,
  53 streams, 473 seconds. External ExitLag endpoints are now visible.
- Analyzer initially reported ~30–40% server retrans on several flows. Packet
  forensics found 1,559 frames with Ethernet padding. For 176.126.84.210:19457,
  all 130 reported server repeats disappeared after trimming to IPv4 total length;
  no same-payload or raw-frame repeats were present. The bug was in my analyzer.
- Production now ends TCP payload at `14 + ip_total`; raw frame byte counts remain.
  Added padded pure ACK and padded TLS ClientHello regressions. 90 checks PASS.
  Original-capture report after the fix matches the trimmed proof line-for-line:
  overall ↑3/2054 (0.1%), ↓46/2391 (1.9%), not fake ↓29.9%. Main target 0%.
- v1.9.3 layout/build/package/screenshot gates PASS. Canonical root/GitHub untouched.

### Session 12 (2026-12-03) — capture GUI freeze reproduced and fixed, v1.9.4
- Danil reported repeated Not Responding during dumps, with ExitLag and without.
  Screenshots showed live-table rows and active captures. Both supplied pcaps valid:
  ExitLag 316,192 packets / 404 s / 349.7 MB; Brave 349,807 packets / 280 s / 306.8 MB.
- Root cause: `_flush_packets()` rendered unbounded bursts, then deleted old rows one
  by one and fetched all 2,000 children on every delete. Controlled 30,000-row burst
  blocked the GUI 23.1 s. No capture/filter/pcap-write change was needed.
- Fix: maximum 1,000 rows per 200 ms pass, one bulk delete for excess, 2,000-row cap.
  New `pkt_view_dropped` counts display-only overflow and is shown in capture status.
  Capture packet totals and pcap writes remain untouched.
- Regression: 30,000-row burst drains, capture stays alive, table stays at 2,000,
  overflow is disclosed. 93 checks PASS. Production probe: total 0.165 s, worst pass
  7 ms (old 23.1 s). v1.9.4 layout/build/package/screenshot PASS.
- FIELD GATE OPEN: Danil should repeat an active capture with and without ExitLag,
  confirm GUI stays responsive and Stop works, then check the pcap packet count.

### Session 13 (2026-12-03) — v1.9.4 published and directory split cleaned
- Published working source to private GitHub `main`: commit `bba31a3`
  (`Harden capture analysis and field diagnostics`), verified with ls-remote.
- Merged older canonical field captures before replacement. Full working→new copy:
  281 files / 1,792,026,477 bytes, `verify_copy.py --sample 10` => trees match.
  Installed at canonical `C:\LLM\Goodline\TcpShark`; all 93 smoke + layout checks PASS.
- Deleted only Danil-approved duplicate app/staging dirs and five hash-verified
  duplicate field pcaps. Read-only Git objects required a scoped chmod on delete
  targets only. Total deleted 4,299,164,745 bytes (4.00 GiB). No cloud operation.
- Final: canonical app 1.7 GB; App evidence/legacy folder 146 MB. App no longer
  contains a second working app. Eleven old release ZIPs preserved and hash-verified
  under `App\legacy-builds`; original v1.2 ZIP retained. Canonical package valid.

### Session 14 (2026-12-04) — OBS removed completely, v1.10.0
- Danil explicitly removed OBS from separate plans and the app. D18 supersedes D12:
  OBS dropped completely. Historical notes remain; current to-do/on-hold lists have
  no OBS task. ROADMAP/ARCHITECTURE now describe six tabs.
- Removed OBS import, tab UI, worker methods and shutdown hooks from app.py.
  Deleted OBS-only `tcpshark/streaming.py`. Normal capture/tracing/iperf/analyzer
  paths untouched. Removed three OBS-specific smoke checks while retaining the
  server GUI assertion; 91 checks PASS. Six-tab layout PASS at both short sizes.
- Built v1.10.0 EXE/ZIP. Packaged launch, direct screenshot and ZIP integrity PASS;
  screenshot visually confirms no OBS tab. EXE 11,408,496 bytes; ZIP 11,129,378 bytes.

### Session 15 (2026-12-04) — exact process names and PIDs, v1.10.1
- Danil confirmed ExitLag detection was correct: the app was closed, but the service
  remained. No wording/detection change. He requested exact process/service details.
- `environ.check_processes()` now reports known label + executable + all matching PIDs,
  sorted. Example: `ExitLag (service): exitlagpmservice.exe (PID 4584)`. Multiple
  instances are listed together. App prints these details in the existing warnings.
- Synthetic regression covers service + two PIDs for ExitLag.exe. 92 checks PASS;
  six-tab layout PASS. Package/publish v1.10.1.

### Session 16 (2026-12-04) — reliable website/DNS diagnostics, v1.11.0
- D19 approved. Work stayed in the fresh `C:\LLM\Goodline\App\TcpShark\` copy;
  canonical source and GitHub were not edited. Baseline commit a95d781 was clean.
- New shared `dnscheck.py`: validated A/UDP answers, distinct timeout/NXDOMAIN/no-A/
  server/stop states, adapter+DHCP/static labels, factual CDN mismatch wording.
- New `sitecheck.py`: full URL path/query, every returned IPv4, direct-IP HTTP with
  correct Host/SNI, redirect/final URL and first-response timing. Certificate
  validation remains disabled and disclosed; no full-browser speed claim.
- Website/server Copy/Save, DNS Stop/Copy/Save and on_close worker stops added.
  Latest website/server/DNS text reports now enter the escalation ZIP.
- Verification: original 92 smoke PASS; new 25 controlled site/DNS checks PASS;
  six-tab layout PASS at 1100×500 and 900×500. Real goodline.ru: DNS matched
  8.8.8.8/1.1.1.1, TCP+TLS 1.3 passed, HTTP 200 in 1.4 s; evidence saved under
  `App\field_20261204`. Packaged launch, main/tab screenshots and ZIP gate PASS.
- Built `dist\TcpShark_v1.11.0.zip`; EXE 11,417,140 bytes. No commit/push.
  Danil's field comparison on office/subscriber PCs remains the next real-use gate.

### Session 17 (2026-12-04) — Russian README and GitHub pre-release, v1.11.0
- Danil approved full v1.11.0 source publication and pre-release status (D20).
- Added Russian `README.md`: purpose, six tool areas, requirements, quick start,
  limitations, build/test commands, project structure and release download.
- Re-ran 92 smoke + 25 controlled site/DNS checks in the working and staging trees.
  A fresh staging clone initially lacked the ignored iperf3 runtime; copied that
  test-only runtime from the working tree. No production code was changed for it.
- Published source + README in commit `149a61a` (`Add v1.11.0 diagnostics and Russian README`).
  Tag `v1.11.0` points to the same commit. Created GitHub pre-release and uploaded
  `TcpShark_v1.11.0.zip` (11,138,342 bytes).
- Independently downloaded the private release asset: SHA-256 matched the local
  `46e18665685f7a12b19d08c2a808903fe42be1640921e12e9ea1fd2a8c65b3e3`;
  ZIP integrity PASS, contents exactly `TcpShark.exe` + `README.txt`.
- Repository remains private; no collaborator access changed.

### Session 18 (2026-12-17) — manual iperf server and complete silent trace, v1.12.0
- Danil selected an unsaved manual iperf server, silent trace rows through TTL 30,
  and replacement of the existing repository history/releases (D21/D22). A mistaken
  tracer option was explicitly corrected before planning; the route must not end at
  the last responding router.
- Removed the built-in server and added an empty IP/hostname field on each launch.
  Empty input stops before executable lookup/download; the entered address goes to
  `iperf3 -c`; port 5201 and the approved 60-second reports remain unchanged.
- Discovery now keeps silent trailing TTLs through 30 when the destination does not
  answer. Every retained hop continues statistics probes; a later answer fills its
  address and counters. Normal destination completion and intermediate gaps remain.
- Verification: 95 smoke + 25 controlled site/DNS checks PASS; six-tab layout PASS at
  1100×500 and 900×500. Packaged launch, main screenshot, direct iperf-tab screenshot,
  ZIP integrity/content and old-address scans of the new EXE/ZIP all PASS.
- Final review also pinned normal completion to the destination TTL, ignoring later
  answers from the same discovery batch. Rebuilt EXE 11,423,320 bytes and ZIP
  11,144,133 bytes. Final ZIP SHA-256:
  `4d6bfcec20db745c1421321713c4f2d424f585dc928d789035c0c4bdf65af0bd`.
- Live iperf and the originally failing ICMP-blocked route remain Danil's field gates.
  GitHub shows one clean v1.12.0 commit with a private mirror backup; old releases/tags
  are removed. The old pre-cleanup commit remains reachable by exact SHA, so the
  repository stays private until GitHub purges old objects or the repo is recreated.

### Session 19 (2026-12-18) — repository recreated to remove cached history
- Danil selected delete/recreate (D23). The pre-cleanup mirror remains at
  `App\.release-work\tcpshark-private-backup-20261217.git`; clean source and the
  verified v1.12.0 ZIP remain local before any remote deletion.
- Remote deletion was refused with 403. The token belongs to IGisanoI and has admin
  repository rights, but scopes are `gist, repo, workflow` without `delete_repo`.
  The existing repository remains private and unchanged. Danil must delete it through
  GitHub Settings; then the clean source/release can be restored as private.
- Danil confirmed manual deletion. The old repository returned 404 before recreation;
  new private repository ID 1501077263 replaced old ID 1472849297. Clean source and
  the verified v1.12.0 release are restored under the same repository name.
- After recreation, the old commit returned No commit found, remote refs contained only
  clean main/v1.12.0, and the downloaded release ZIP matched SHA-256
  `4d6bfcec20db745c1421321713c4f2d424f585dc928d789035c0c4bdf65af0bd`.
- Danil explicitly approved public access (D24). Anonymous public repository and release
  access passed; the old commit remained unavailable and the public ZIP hash matched.

### Session 20 (2026-12-18) — minimum window and complete controls, v1.12.1
- Danil supplied five clipped-window screenshots and selected layout fix option 1 (D25).
  Measurements showed environment requested width 1351 px because its expanding report
  was packed beside the action panel; the bottom bar requested 916 px.
- Added `minsize(1000, 500)`, kept the 1100×600 default, and packed environment actions
  plus archive below the report before the expanding text. Environment requested width
  fell to 754 px. No diagnostic commands or report logic changed.
- Rebuilt the layout gate: tiny 533×484 geometry is refused; labels, nested controls,
  notebook/tab strip and bottom bar are checked at 1100×500 and 1000×500. Direct
  screenshots of all six tabs at 1000×500 were opened and visually passed.
- Verification: 95 smoke + 25 controlled site/DNS checks PASS; strengthened layout and
  packaged launch/ZIP gates PASS. EXE 11,422,619 bytes; ZIP 11,143,631 bytes; SHA-256
  `8f1391e65f1ba1821a176f6ea3eedcbf393ff24ca6db379714dcb64ad9cd2adf`.
- Published as a normal public v1.12.1 commit/pre-release. Clean v1.12.0 remains available;
  no history rewrite. Danil's display-scaling field check remains the final real-use gate.

### Session 21 (2026-12-18) — full DNS Note column, v1.12.2
- Danil's three screenshots showed that Note stayed narrow at every window size.
  Root cause: fixed 150 px width and no stretch, while the common CDN note requires
  260 px before cell padding. Approved option 1 (D26): 280 px + stretch, no scrollbar.
- Added a controlled regression that measures the real Russian text with Tk font and
  requires sufficient width plus `stretch=True`. Other columns and minimum size remain.
- Captured the DNS tab at 1000×500 with the real warning row; the complete message
  `ОТЛИЧАЕТСЯ от большинства; возможен CDN` is visible.
- Verification: 95 smoke + 26 controlled site/DNS checks, minimum-layout audit,
  packaged launch and ZIP integrity PASS. EXE 11,423,423 bytes; ZIP 11,144,408 bytes;
  SHA-256 `f0e5b0f2d93236c63121b5ceaa91e930818d0f8608d6db19c1431eca36eae2a5`.
- Published as a normal public v1.12.2 commit/pre-release. Earlier clean releases remain.

## 4. Files
| File | State |
| --- | --- |
| `C:\LLM\Goodline\TcpShark\` | Published canonical v1.10.1, untouched in session 16 |
| `C:\LLM\Goodline\App\TcpShark\` | **v1.12.2 working source + verified public release** |
| `C:\LLM\Goodline\App\TcpShark_v1.2_full.zip` | Original v1.2 archive, retained |
| `C:\LLM\Goodline\App\legacy-builds\` | 11 historical release ZIPs, hash-verified |
| `C:\LLM\Goodline\App\field_*\` | Evidence/reports/screenshots; six-tab minimum-size proof added 2026-12-18 |
| `tcpshark\` (package, 14 modules) | Six-tab app; new shared site/DNS engines |
| `build.py` | Build pipeline, tested — produces exe + colleague zip |
| `README.md` | Russian project guide, published on GitHub |
| `tests\smoke_test.py` | 95 checks including manual iperf and silent trace tails, PASS |
| `tests\site_dns_test.py` | 26 controlled website/DNS/report checks including real Note text width, PASS |
| `tests\layout_audit.py` | Enforced 1000×500 minimum; labels/nested controls/tab strip/bottom gate, PASS |
| `tests\iperf_live_audit.py` | Earlier real startup/final summary gate, unchanged |
| `tests\package_audit.py` | Packaged launch + PrintWindow + ZIP gate, PASS |
| `tools\split_source.py` | The v1.2→package slicer (historical record) |
| `docs\` | 6 docs, updated through v1.12.2 DNS column work |
| `App\TcpShark\dist\` | TcpShark_v1.12.2.zip + EXE 11,423,423 bytes, verified |

## 5. To-do

- [x] Phase 1: move, modularize, build pipeline — DONE (session 2)
- [x] Phase 2: environment tab + fix actions + escalation archive + block signals — DONE v1.3.0 (session 3)
- [x] Phase 3a: «Разобрать дамп» engine + GUI — DONE v1.4.0
- [x] Phase 3b: «Проверить сервер» — DONE v1.5.0; response latency stats remain optional
- [x] OBS diagnostics — REMOVED v1.10.0 (D18); no field task remains
- [x] Reliable website/DNS diagnostics + report actions/escalation — DONE v1.11.0 (D19)
- [ ] Field-check v1.11.0 on the same website from office and subscriber PCs; compare reports
- [ ] Field-check v1.12.0: enter a real iperf server and repeat the previously truncated ICMP-blocked trace
- [ ] Field-check v1.12.1 at Danil's display scaling: try to shrink below 1000×500 and inspect all six tabs
- [ ] Field-check v1.12.2 DNS Note: confirm the full CDN note at minimum size and after resizing columns/window
### Comprehensive programme (agreed 2026-11-29; D12–D15)

**Phase A — reliability first (code complete in v1.6.0)**
- [x] Capture open/compile/setfilter/read/write/import/pump/callback failures reach
  manual, background and OBS GUIs; clear stopped/failed state, no silent dead worker.
- [x] Safe admin-only Npcap self-test with device list, filter, read timeout and
  clean close; no settings changes.
- [x] Synthetic packet-through-pump + pcap write/read and induced-failure tests;
  background counter coverage; live WPCAP/global and thread exception audit.
- [x] Dump path, packet count, warnings and errors shown without blind success.
  Bottom status wraps; all seven tabs pass 1100×500 and 900×500 geometry audits.
- [x] Full smoke suite, packaged launch, real screenshots and ZIP validation.
- [x] FIELD GATE (Danil, admin): v1.6.0 Npcap self-test passed; normal Brave
  capture produced 11,133 packets / 41 streams with path/count/report confirmed.

**Phase B — analyzer correctness and depth (CODE/PACKAGE COMPLETE v1.8.0, D17)**
- [x] Robust stream handling: out-of-order segments, mid-stream captures,
  retransmits, TCP reassembly for split/coalesced TLS ClientHello, IPv4 pcap only.
- [x] Bidirectional data→ACK latency: median/p95/max/sample count. Retransmission
  percentages with explicit denominators; connect timing stays separate.
- [x] One capture-wide 5-second timeline: sent/received throughput, retrans, RST,
  FIN and final partial window. No per-stream timelines or graphs in this release.
- [x] Preserve top-8, show-all and site/IP filtering; short factual Russian output,
  no auto-verdicts. Copy/Save uses the currently displayed report text.
- [x] Automated/package verification: known-truth synthetic captures, both existing
  Brave/Goodline dumps, 76 smoke checks, layout, packaged report GUI/screenshots/ZIP.
- [ ] Danil's real admin field test: fresh capture + report + Copy/Save. Only after
  this passes may Phase B and v1.8.0 be called field-finished.

**Phase C — shorten the real support calls**
- Keep tabs (D7), add smarts inside tools: site check correlates environment,
  server/TLS results and block signals; selected game/process finds likely server
  endpoints without requiring Wireshark skill.
- Make escalation one coherent package: chosen pcap(s), analyzer output, trace,
  iperf and environment text (D10). Include server-check results too.
- Expand VPN/DPI/local-relay detection only from real observations/tickets.
- Preserve consultant-controlled fixes with warnings; never change settings during
  a remote session without Danil's explicit choice.
- Done when representative cases need fewer separate tools and produce an
  escalation package without manual reconstruction.

**Phase D — field validation and quality gates**
- Test matrix: working/broken DNS, blocked TLS with TCP success, packet loss,
  VPN/proxy/DPI interference, game endpoint discovery, loopback relay, no admin.
- Compare against known tools/results; record expected vs observed, false positives
  and limitations. Field-test current releases on real calls where safe.
- Measure actual call time saved against the old 30–50 min baseline when possible.
- Every release: full smoke suite, packaged launch, affected feature field test,
  docs/log update, commit + push. Bugs found in the field become regression tests.

**Phase E — later product evolution**
- Revisit report history, comparison of good/bad captures, offline ASN/geolocation,
  live graphs and optional advanced views only if call evidence justifies them.
- Any simplified subscriber experience needs a NEW requirements discussion;
  the old one-button concept is dropped (D13).

**On hold / dropped**
- OBS diagnostics: DROPPED completely in v1.10.0 (D18); no separate tasks remain.
- Subscriber one-button mode: DROPPED (D13).
- NIC CRC/statistics reset: unproven idea; evaluate experimentally before building.
- No partner ideas list; no internal Goodline software integration (D5/D8).

### Handoff for the next chat
- Current build: `C:\LLM\Goodline\App\TcpShark\dist\TcpShark_v1.12.2.zip`.
  DNS Note starts at 280 px and stretches; the common CDN warning fits at 1000×500.
  Minimum window, environment actions, manual iperf and trace behavior stay unchanged.
- Gates: 95 smoke + 26 controlled site/DNS checks, strengthened six-tab layout,
  packaged launch and valid ZIP all PASS. The full-note DNS screenshot was opened in
  `App\field_20261218\minimum\dns_v1.12.2.png`; package screenshot is
  `App\TcpShark_v1.12.2_preview.png`.
- GitHub is PUBLIC. v1.12.2 is a normal commit/pre-release; earlier clean releases remain.
- Next field gates: confirm the full DNS Note at minimum size and after resizing. Also
  check minimum-window behavior, manual iperf and the previously truncated trace.
- Previous capture field gate PASSED. OBS and one-button work stay dropped. No IPv6
  expansion (D15). HTTPS still hides content (D16); no-SNI names are never invented.

## 6. How we work here

- Corporate project: internal IPs and Goodline internals stay OUT of anything synced to Drive. Base rule: `knowledge\corporate` never leaves the SSD — same discipline here.
- Judge every feature by one question: does it shorten the call or improve the diagnosis?
- Output style for the app (from TcpShark context): simple and short, no auto-verdict summaries unless the user asks.
- Every code change must keep `python tests\smoke_test.py` green; every release is built with `python build.py`.
- Git workflow (repo: https://github.com/IGisanoI/tcpshark, PUBLIC): commit changes with clear messages; `git push` when a work chunk is done. GitHub credentials are cached in Windows Credential Manager on Danil's PC. NOTE (2026-11-26): the GitHub MCP plugin calls glitched in-session (would not emit); repo was created via the REST API with the cached credential instead. Retry the plugin next time.
