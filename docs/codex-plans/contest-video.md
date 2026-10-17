# Contest demonstration video

Status: COMPLETE. Owner: coordinating agent.

Acceptance: a playable MP4, at most 120 seconds, with real local PacketScope
interactions, a visible cursor, click/key indicators and readable English
subtitles. Demonstrate inspection, comparison, annotation, schema validation,
and an actual project export/restore. Use synthetic data only.

- [x] Inspect implemented workflows and available recording tools.
  Evidence: phase5 and phase29 browser scenarios; installed Chromium/FFmpeg;
  Windows and WSL Python 3.12.7 available. OpenProject connector is prohibited
  DevSpace, so no work package can be inspected or changed.
- [x] Record a compact investigation and verify action assertions/downloads.
  First take: 104 seconds of scripted scenes, 106.68 seconds in the recorded
  WebM; genuine downloads and project restore passed; no browser/HTTP 5xx errors.
  Validation asserted 4/6 packets, VIOLATED and INCOMPLETE. Visual review found
  the last diagnostic too low in frame; a second take targets its heading.
- [x] Encode MP4; verify duration, subtitles, cursor/click visibility and frames.
  Final MP4: H.264, 1920x1080, 25 fps, 106.68 seconds, 7,896,536 bytes.
  Full FFmpeg decode passed. Extracted contact sheet and full-resolution
  validation frame inspected: both seeded defect statuses are visible, English
  captions readable, cursor/click ring present. Separate SRT has 14 captions.
- [x] Run project check and review changes; deliver video and captions.
  `make test`: 164 passing tests. Node syntax and staged diff whitespace checks
  passed. Application source and dependencies unchanged.

Output: test-artifacts/contest-demo/ (ignored local media and synthetic exports).
Checks: WSL `make test`: 164 tests passed in 35.535 seconds. Recording script
passes Node syntax checking. No remaining implementation or verification work.
