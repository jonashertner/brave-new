// Exercise app.js and the real sealing path with no network and no clipboard.
import test from "node:test";
import assert from "node:assert/strict";
import {setTimeout as wait} from "node:timers/promises";

class Control extends EventTarget {
  value = "";
  dataset = {};
  hidden = true;
  classList = {add(){}, remove(){}, toggle(){}};
  append() {}
  focus() {}
  replaceChildren() {}
  setAttribute() {}
  querySelectorAll() { return []; }
  click() { this.dispatchEvent(new Event("click")); }
}

test("The draft survives navigation, overlapping shortcuts and a temporary upload failure", async () => {
  const controls = new Map();
  const get = id => {
    if (!controls.has(id)) controls.set(id, new Control());
    return controls.get(id);
  };
  const tabs = ["send","verify"].map(room=>{
    const tab=get("tab-"+room);
    tab.dataset.roomTab=room;
    return tab;
  });
  const doc = Object.assign(new Control(),{
    documentElement:new Control(),head:new Control(),
    getElementById:get,createElement:()=>new Control(),
    querySelector:()=>null, querySelectorAll:selector=>selector.includes("data-room-tab")?tabs:[]
  });
  let attempts=0;
  Object.assign(globalThis,{
    document:doc,location:new URL("https://example.invalid/"),
    window:new EventTarget(), addEventListener(){},requestIdleCallback(){},
    fetch:async url=>{
      assert.equal(url,"/api/v1/blobs");
      attempts++;
      await wait(25);
      return Response.json({}, {status:503});
    }
  });
  await import("../site/app.js");
  const note=get("note-input");
  note.value="Disposable test";
  note.dispatchEvent(new Event("input"));
  tabs[1].click();
  assert.equal(doc.documentElement.dataset.room,"verify");
  tabs[0].click();
  assert.equal(note.value,"Disposable test");
  get("seal-btn").click();
  doc.dispatchEvent(Object.assign(new Event("keydown"),{ctrlKey:true,key:"Enter"}));
  for(let i=0;i<200 && get("seal-btn").disabled;i++)await wait(20);
  assert.equal(attempts,1);
  assert.equal(get("fallback-box").hidden,false);
  assert.match(get("fallback-msg").textContent,/503/);
  assert.equal(note.value,"Disposable test");
  note.dispatchEvent(new Event("input"));
  assert.equal(get("fallback-box").hidden,true);
});

test("A clipboard reminder cannot erase a later copy or report an unverified clear", async t => {
  const {scheduleClipboardReminder, cancelClipboardTimer} = await import("../site/seal-flow.js");
  const status = {};
  let writes=0;
  const before=Object.getOwnPropertyDescriptor(navigator,"clipboard");
  Object.defineProperty(navigator,"clipboard",{configurable:true,value:{
    async writeText(){ writes++; throw Error("denied"); }
  }});
  t.after(()=>{
    cancelClipboardTimer();
    if(before)Object.defineProperty(navigator,"clipboard",before);
    else delete navigator.clipboard;
  });
  scheduleClipboardReminder(status,0.005);
  await wait(35);
  assert.equal(writes,0);
  assert.match(status.textContent,/Clear your clipboard if/);
  scheduleClipboardReminder(status,0.005);
  cancelClipboardTimer();
  await wait(35);
  assert.match(status.textContent,/Reminder in/);
});
