/* Local recording only. Requires the existing Playwright dev dependency,
 * Python-generated synthetic assets and a server at 127.0.0.1:18765.
 * node scripts/record_contest_demo.cjs
 */
const { chromium, expect } = require('@playwright/test');
const fs = require('node:fs/promises');
const path = require('node:path');
const out = path.resolve('test-artifacts/contest-demo');

function overlay() {
  document.addEventListener('DOMContentLoaded', () => {
    const root = document.createElement('div');
    root.id = 'recording-overlay';
    root.innerHTML = `<style>
      #recording-overlay{position:fixed;inset:0;pointer-events:none;z-index:2147483647;font-family:Arial,sans-serif}
      #demo-caption{position:absolute;bottom:24px;left:10%;right:10%;padding:19px 26px;background:rgba(3,10,20,.96);border:1px solid #5eead4;border-radius:12px;color:#fff;font-size:27px;line-height:1.3;text-align:center;box-shadow:0 4px 30px #0008}
      #demo-chapter{position:absolute;right:24px;top:20px;background:#071322ee;border:1px solid #315367;color:#6ee7d0;padding:10px 16px;border-radius:8px;font-size:17px;letter-spacing:1px}
      #demo-key{position:absolute;right:30px;bottom:128px;background:#0c2637;color:white;padding:12px 20px;border:2px solid #6ee7d0;border-radius:9px;font-size:23px;opacity:0}
      #demo-cursor{position:absolute;top:0;left:0;width:28px;height:36px;filter:drop-shadow(1px 2px 2px #000);transform:translate(940px,460px)}
      .demo-ring{position:absolute;width:62px;height:62px;margin:-31px;border:4px solid #6ee7d0;border-radius:50%;background:#5eead433;animation:demo-click .8s ease-out forwards}
      @keyframes demo-click{0%{transform:scale(.4);opacity:1}100%{transform:scale(1.3);opacity:0}}
    </style><div id="demo-chapter">PACKETSCOPE / LOCAL INVESTIGATION</div><div id="demo-caption"></div><div id="demo-key"></div><svg id="demo-cursor" viewBox="0 0 28 36"><path d="M2 2 L2 28 L9 22 L15 34 L21 31 L15 20 L25 19 Z" fill="white" stroke="#071322" stroke-width="2"/></svg>`;
    document.documentElement.append(root);
    window.addEventListener('mousemove', e => { root.querySelector('#demo-cursor').style.transform = `translate(${e.clientX}px,${e.clientY}px)`; });
    window.addEventListener('pointerdown', e => {
      const ring = document.createElement('div'); ring.className = 'demo-ring';
      ring.style.left = e.clientX + 'px'; ring.style.top = e.clientY + 'px';
      root.append(ring); setTimeout(() => ring.remove(), 850);
    }, true);
  });
}

(async () => {
  await fs.mkdir(out, { recursive: true });
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1920, height: 1080 },
    recordVideo: { dir: path.join(out, 'raw'), size: { width: 1920, height: 1080 } }, reducedMotion: 'reduce' });
  await context.addInitScript(overlay);
  const page = await context.newPage();
  const errors = []; const assertions = []; const captions = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('response', r => { if (r.status() >= 500) errors.push(`${r.status()} ${r.url()}`); });
  const start = Date.now();
  const pause = ms => page.waitForTimeout(ms);
  const focus = async locator => { await locator.evaluate(e => e.scrollIntoView({ block: 'center', behavior: 'instant' })); await pause(180); };
  const aim = async locator => {
    await locator.scrollIntoViewIfNeeded();
    const b = await locator.boundingBox(); if (!b) throw new Error('Invisible recording target');
    await page.mouse.move(b.x + b.width / 2, b.y + Math.min(b.height / 2, 30), { steps: 18 }); await pause(160);
  };
  const click = async locator => { await aim(locator); await locator.click(); await pause(250); };
  const button = name => page.getByRole('button', { name, exact: true });
  const fill = async (selector, value) => { const l=page.locator(selector);await click(l);await l.fill('');await l.pressSequentially(value, {delay:45}); };
  const key = async name => {
    await page.evaluate(text => { const e=document.querySelector('#demo-key'); e.textContent=text; e.style.opacity=1; }, name);
    await page.keyboard.press(name); await pause(800);
    await page.evaluate(() => document.querySelector('#demo-key').style.opacity=0);
  };
  const upload = async (selector, filename) => {
    const l=page.locator(selector); const id=selector.slice(1);
    const label=page.locator(`label[for="${id}"]`);
    if (await label.count()) { await aim(label); await page.mouse.down();await page.mouse.up(); }
    await l.setInputFiles(path.join(out,filename)); await pause(350);
  };
  const shot = async name => page.screenshot({path:path.join(out,name+'.png')});
  async function scene(chapter, text, seconds, action) {
    const begin=(Date.now()-start)/1000;
    await page.evaluate(({chapter,text})=>{document.querySelector('#demo-caption').textContent=text;document.querySelector('#demo-chapter').textContent=chapter;},{chapter,text});
    if(action) await action();
    const remaining=seconds*1000-(Date.now()-start-begin*1000);if(remaining>0)await pause(remaining);
    captions.push({start:begin,end:(Date.now()-start)/1000,text});
    console.log(JSON.stringify({chapter,seconds:captions.at(-1).end.toFixed(1)}));
  }
  try {
    await page.goto('http://127.0.0.1:18765');
    await scene('01 / PRIVATE BY DESIGN','Investigate binary protocols locally. No cloud, no telemetry. Synthetic captures throughout.',5);
    await scene('02 / LOAD REAL EVIDENCE','Load eight synthetic packets and inspect the analysis produced by the local engine.',7,async()=>{
      await click(button('Load demo')); await expect(page.locator('#summary-grid')).toContainText('8');
      await focus(page.locator('.summary-panel')); assertions.push('8 packet demo analyzed');
    });
    await scene('03 / HYPOTHESIS → BYTES','Select a counter or length candidate. Inspect its offsets, supporting bytes and caveats.',8,async()=>{
      const card=page.locator('#hypotheses-view .hypothesis-card').filter({hasText:/counter|length/i}).first();
      await focus(card);await click(card);await focus(page.locator('#evidence-view'));
      await expect(page.locator('#evidence-view')).toContainText(/Evidence basis|What would help confirm/i);await shot('evidence');
    });
    await scene('04 / COMPARE MESSAGES','Compare three packets side by side. Jump between differences instead of scanning every byte.',8,async()=>{
      await click(button('Compare'));await aim(page.locator('#compare-select'));await page.locator('#compare-select').selectOption(['0','1','2']);
      await click(button('Next diff'));await focus(page.locator('#comparison-view'));await expect(page.locator('#compare-status')).toContainText('3 packets');await shot('compare');
    });
    await scene('05 / CHECK THE CHECKSUM','Inspect CRC-16 candidates and their evidence. Automatic findings remain hypotheses.',7,async()=>{
      await click(button('CRC'));await focus(page.locator('#crc-view'));await expect(page.locator('#crc-view')).toContainText('CRC-16');
    });
    await scene('06 / HUMAN CONTEXT','Record a human annotation for the header: offset zero, two bytes, big-endian.',9,async()=>{
      await click(button('Overview'));await focus(page.locator('#annotation-form'));
      await fill('#annotation-label','reviewed header');await fill('#annotation-width','2');
      await aim(page.locator('#annotation-endian'));await page.locator('#annotation-endian').selectOption('big');
      await click(button('Add annotation'));await expect(page.locator('#annotations-view')).toContainText('reviewed header');
    });
    await scene('07 / REVERSIBLE EDITS','Refine the annotation, then undo and redo the change without losing the investigation.',8,async()=>{
      await click(button('Edit'));await fill('#annotation-label','reviewed message header');await click(button('Update annotation'));
      await key('Control+z');await expect(page.locator('#annotations-view')).toContainText('reviewed header');
      await key('Control+y');await expect(page.locator('#annotations-view')).toContainText('reviewed message header');
    });
    await scene('08 / SAVE THE INVESTIGATION','Export the investigation to JSON, including analysis and the reviewed annotation.',6,async()=>{
      const download=page.waitForEvent('download');await click(button('Export JSON'));await (await download).saveAs(path.join(out,'investigation.json'));
      assertions.push('Project JSON downloaded');
    });
    await scene('09 / RESTORE YOUR WORK','Reload the app and restore the saved file. The annotation and analysis return.',8,async()=>{
      await page.reload();await page.evaluate(()=>{document.querySelector('#demo-caption').textContent='Reload the app and restore the saved file. The annotation and analysis return.';document.querySelector('#demo-chapter').textContent='09 / RESTORE YOUR WORK';});
      await upload('#project-file','investigation.json');await expect(page.locator('#status')).toContainText('Restored saved project');
      await focus(page.locator('#annotations-view'));await expect(page.locator('#annotations-view')).toContainText('reviewed message header');assertions.push('Saved project restored with annotation');
    });
    await scene('10 / A HARDER CAPTURE','Analyze six request/response messages: variable-length payloads, nested records and two seeded defects.',7,async()=>{
      await upload('#packet-file','request-response.jsonl');await click(button('Analyze locally'));
      await expect(page.locator('#status')).toContainText('Analyzed 6 packet');await focus(page.locator('.summary-panel'));
    });
    await scene('11 / APPLY REVIEWED STRUCTURE','Apply a separately supplied reference schema. Nested records become inspectable field values.',8,async()=>{
      await upload('#schema-file','reviewed.schema.json');await click(button('Fields'));await focus(page.locator('#fields-view'));
      await expect(page.locator('#fields-view')).toContainText('records[0]');await shot('nested-fields');
    });
    await scene('12 / VALIDATE ANOTHER INPUT','Validate a separately loaded copy of the synthetic capture against the reviewed schema.',8,async()=>{
      await upload('#schema-validation-file','request-response.jsonl');await aim(page.locator('#schema-validation-format'));await page.locator('#schema-validation-format').selectOption('jsonl');
      await click(button('Run validation'));await expect(page.locator('#schema-validation-status')).toContainText('Validation complete');
      await focus(page.locator('#schema-validation-summary'));
    });
    await scene('13 / FIND THE SEEDED DEFECTS','Four of six packets pass. A bad CRC is VIOLATED; a truncated message is INCOMPLETE.',9,async()=>{
      const report=page.locator('#independent-schema-validation-report');await expect(report).toContainText('VIOLATED');await expect(report).toContainText('INCOMPLETE');await expect(report).toContainText(/4\/6 packet/);
      await focus(report.getByText('Packet 5 · INCOMPLETE', {exact:true}));await shot('validation');assertions.push('Independent validation: 4/6, VIOLATED and INCOMPLETE');
    });
    await scene('14 / EVIDENCE YOU CAN KEEP','Export the final investigation. Inspect, compare, annotate, validate and save — all locally.',6,async()=>{
      await click(button('Overview'));const download=page.waitForEvent('download');await click(button('Export JSON'));await (await download).saveAs(path.join(out,'validated-investigation.json'));await focus(page.locator('.summary-panel'));await shot('final');
    });
    if(errors.length)throw new Error(errors.join('\n'));
    const timestamp=s=>{const ms=Math.round(s*1000);return `${String(Math.floor(ms/3600000)).padStart(2,'0')}:${String(Math.floor(ms/60000)%60).padStart(2,'0')}:${String(Math.floor(ms/1000)%60).padStart(2,'0')},${String(ms%1000).padStart(3,'0')}`;};
    await fs.writeFile(path.join(out,'PacketScope-contest.en.srt'),captions.map((c,i)=>`${i+1}\n${timestamp(c.start)} --> ${timestamp(c.end)}\n${c.text}\n`).join('\n'));
    const video=page.video();await context.close();await video.saveAs(path.join(out,'recording.webm'));
    await fs.writeFile(path.join(out,'verification.json'),JSON.stringify({assertions,errors,captions,durationSeconds:(Date.now()-start)/1000},null,2));
  } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1;});
