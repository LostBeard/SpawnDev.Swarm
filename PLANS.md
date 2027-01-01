# SpawnDev.Swarm: plans

What TJ asked for, with date and state. Read it at the start of a session, add a new wish the same day (also small ones and "not now"), go through it before each release.
Collected on 2026-12-28 from TJ's messages on this PC since 2026-11-27 and from the exported sessions in `_sessions` (from 2026-09-08). Wishes given on another PC
or before that may be missing: add them when they turn up. The technical plan is `Plans/PLAN-Swarm.md`.

| Date | Wish | State |
|---|---|---|
| 12-28 | **Current priority: BrainSpawn and the stack it runs on, then SpawnGen.** "UI, ML, P2P, it has to be professional and jaw droppingly powerful"; best performance, second only to quality; nothing sloppy; no Python, no native dependencies such as llama.cpp | **Open, comes first** |
| 12-13 | Fix the security advisory (CVE-2026-136568) | Done, 0.3.12 |
| 12-14 | Test peer to peer connections with BrowserStack: devices that are not on our network | Done, 0.3.13: direct from our network, by TURN between two BrowserStack machines |
| 12-24 | Every SpawnDev package on nuget.org carries the SpawnDev icon (the current one is in SpawnDev.ILGPU) | Done |
| 12-28 | Keep the stats of every test run, so that drift in speed shows: "that is how we know when we are making things worse or better" (passed on by Worf) | Goes on: total and counts were kept, the times of the single tests since 12-28 (`_TestStats/durations`) |
| 12-29 | Fewer releases per day (Hive had four in 24 hours): fixes and features go into the library, then ONE release; what is known to belong in a version goes in before it is out, not into a next one. "Sometimes there is a good reason" | Goes on. 0.3.26 waits for the same list as Hive 0.3.18 (see its PLANS.md) |
| 12-29 | **No releases to nuget.org** "until we have everything ready for BrainSpawn to run with FAST engines on our supported models. Not even BrainSpawn gets another release until we have a LOT more of the work actually in there. We have been releasing too much too fast without actually putting in everything we have planned and it is slowing us down." (to Tuvok, who passed it on) | **In force**, except for the stables of 12-31, which TJ asked for before the speed goal is met (0.3.26 is one of them). After that round: local packages only again until TJ says otherwise |

## Open

- A device that closes its page is noticed by the others after 5 to 7 s (six missed heartbeats). Measured 2026-12-31 and 2027-01-01 with a Mac and two iPhones: closing the connections in `pagehide` runs, but reached the others in 1 of 12 cases, so that is no way. Idea: the hub sees at once that the page's WebSocket is gone and tells the room; the others then look whether this device still answers, and close it after about two missed heartbeats. Only a hint: a device may lose the hub and stay connected. Needs the hub (SpawnDev.RTC.Server) and Swarm. Measured 2027-01-01 from the hub's own log (iPhone 17, Galaxy S25, leaving for another page): if the page closes its WebSocket in `pagehide`, the hub sees it 0.01 to 0.13 s after the order to leave, 16 of 16. Without that the iPhone is as quick, but on the Galaxy Chrome keeps the page in its memory and the socket open for up to 9 s. So:
  1. SpawnDev.RTC's tracker client closes its socket in `pagehide`, and connects again when the page comes back from the browser's memory (`pageshow`).
  2. The server tells the room that this peer's socket has ended, only clients that said they understand it (others, such as JS WebTorrent, get nothing new).
  3. Swarm takes it as a hint: two missed heartbeats instead of six, then the session closes. Who still answers stays.
  Built and tested 2027-01-01, not released (RTC 2382d4f, Swarm 44a953f). Step 1 gains little: on an iPhone 17 and a Galaxy S25 the hub sees a left page within 0.11 s without it too. Open: the time on real phones with a hub that tells it, after the hub update.
  Not measured yet: closing the browser's window or the app itself.
