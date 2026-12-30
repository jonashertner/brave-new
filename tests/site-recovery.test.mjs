import {test} from "node:test";
import assert from "node:assert/strict";
import {generateSenderIdentity, signEnvelopeAuth, verifyEnvelopeAuth} from "../site/safety-auth.js";
import {packEnvelope, unpackEnvelope} from "../site/bne2.js";
import {verifyDnssecOutOfBand} from "../site/agents.js";

test("Signed metadata survives safe export names and repeated basenames", async () => {
  const identity = await generateSenderIdentity();
  const files = [".env","Agenda:Date.txt","folder/report.txt","second/report.txt"].map((name,i)=>({
    name, type:"text/plain", bytes:new Uint8Array([i])
  }));
  const data = {note:"Test",files};
  const auth = await signEnvelopeAuth(data, identity);
  const result = unpackEnvelope(packEnvelope({...data,auth}));
  assert.deepEqual(result.files.map(f=>f.name),[".env","Agenda_Date.txt","report.txt","report.txt"]);
  assert.equal((await verifyEnvelopeAuth(result)).verified,true);
  result.files[0].name = "other";
  await assert.rejects(verifyEnvelopeAuth(result));
  assert.throws(()=>packEnvelope({files:[{...files[0],name:"a".repeat(256)}],auth}),/too long/);
});

test("The browser only confirms matching authenticated release results", async () => {
  const root="a".repeat(64);
  function answer(ad=true,status=0) {
    return Response.json({Status:status,AD:ad,Answer:[{type:16,data:"v=bne1; release=1.0.0; sha256="+root}]});
  }
  assert.equal((await verifyDnssecOutOfBand(root,async()=>answer())).state,"verified");
  for (const [hash,resolver] of [
    [null,async()=>answer()],
    [root,async()=>answer(false)],
    [root,async()=>answer(true,2)],
    [root,async url=>url.includes("google")?new Response("",{status:503}):answer()],
    [root,async url=>url.includes("google")?Response.json({Status:3}):answer()]
  ]) {
    assert.equal((await verifyDnssecOutOfBand(hash,resolver)).ok,false);
  }
});

test("CLI and standalone release checks require authenticated DNS answers from both providers", async () => {
  const {queryDnsTxtDoh} = await import("../supply-chain/verify-release-oob.mjs");
  const {opVerifyRelease} = await import("../site/brave-cli.mjs");
  const manifest = new URL("../supply-chain/RELEASE-MANIFEST.json",import.meta.url);
  const {readFileSync} = await import("node:fs");
  const record = JSON.parse(readFileSync(manifest,"utf8")).dnsTxtRecord;
  const {fileURLToPath} = await import("node:url");
  for (const expected of [false,true]) {
    const resolver = async (url) => Response.json({Status:0,AD:expected || url.includes("google"),Answer:[{type:16,data:record}]});
    assert.equal((await queryDnsTxtDoh("_release.example.invalid",resolver)).ok,expected);
    const {report}=await opVerifyRelease({manifest:fileURLToPath(manifest),dns:true,fetchImpl:resolver});
    assert.equal(report.ok,expected);
  }
});
