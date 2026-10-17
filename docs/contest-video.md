# Contest video recording

The recording demonstrates actual local browser interactions using synthetic
data. It includes an animated cursor, click rings, undo/redo key indicators,
English captions, real JSON downloads and a verified project restore. The
independent validation input is a separately loaded copy of the synthetic
reference corpus, not a claim of generalization to unseen protocols.

Prerequisites: the existing npm development dependencies and Chromium,
Python 3.12.7, and FFmpeg. No new runtime dependency is introduced.

1. Start the local server with Python 3.12.7:
   `python -m packetscope.cli serve --host 127.0.0.1 --port 18765`.
2. Generate the local synthetic inputs:

   ```python
   import json
   from pathlib import Path
   from packetscope.demo_protocol import protocol_capture, protocol_reference_schema
   output = Path('test-artifacts/contest-demo')
   output.mkdir(parents=True, exist_ok=True)
   (output / 'request-response.jsonl').write_bytes(protocol_capture())
   (output / 'reviewed.schema.json').write_text(
       json.dumps(protocol_reference_schema()), encoding='utf-8')
   ```

3. Run `node scripts/record_contest_demo.cjs` from the repository root.
4. Encode the recording (captions are already visible in the video):

   ```sh
   ffmpeg -i test-artifacts/contest-demo/recording.webm -c:v libx264 -preset medium -crf 20 -pix_fmt yuv420p -movflags +faststart -an test-artifacts/contest-demo/PacketScope-contest.mp4
   ```

Outputs, synthetic captures and exports stay under the ignored
`test-artifacts/contest-demo/` folder. The separate English SRT and
`verification.json` provide caption timings and completed workflow assertions.
Do not submit the generated project JSON or captures with the contest video.
