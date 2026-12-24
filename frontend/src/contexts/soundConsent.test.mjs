import test from "node:test";
import assert from "node:assert/strict";
import {createPageSoundConsent, clearLegacySoundPreference} from "./soundConsent.mjs";

function fixture(overrides={}) {
  const calls=[];
  const engine={
    setMasterVolume:v=>calls.push(["volume",v]),
    startAmbient:()=>calls.push(["start"]),
    stopAmbient:()=>calls.push(["stop"]),
    playSound:type=>calls.push(["play",type]),
    ...overrides,
  };
  return {calls,engine,consent:createPageSoundConsent(engine)};
}

test("default off; normal interaction and disposal never touch engine",()=>{
  const {consent,calls}=fixture();
  assert.equal(consent.enabled(),false);
  consent.play("awaken");consent.dispose();
  assert.deepEqual(calls,[]);
});
test("legacy persisted permission is removed and denied storage fails closed",()=>{
  const removed=[];
  clearLegacySoundPreference({removeItem:k=>removed.push(k)});
  clearLegacySoundPreference({removeItem(){throw Error("fixture denied")}});
  assert.deepEqual(removed,["qc_audio_enabled"]);
  assert.equal(fixture().consent.enabled(),false);
});
test("only current explicit toggle enables callback and in-page navigation remains enabled",()=>{
  const {consent,calls}=fixture();
  assert.equal(consent.toggle(),true);
  consent.play("navigation");
  assert.deepEqual(calls,[["volume",0.3],["start"],["play","button_click"],["play","navigation"]]);
  assert.equal(consent.enabled(),true);
});
test("revocation immediately disables stale callback and has no disable-click playback",()=>{
  const {consent,calls}=fixture();
  consent.toggle();
  const callback=consent.play;
  assert.equal(consent.toggle(),false);
  callback("navigation");
  assert.deepEqual(calls,[["volume",0.3],["start"],["play","button_click"],["volume",0],["stop"]]);
});
test("fresh page does not inherit earlier consent and disposal stops existing callbacks",()=>{
  const {consent,calls}=fixture();
  consent.toggle();
  const newPage=fixture();
  newPage.consent.play("awaken");
  assert.deepEqual(newPage.calls,[]);
  consent.dispose();consent.play("navigation");
  assert.deepEqual(calls.slice(-2),[["volume",0],["stop"]]);
});
test("unsupported playback fails to off and later interactions remain silent",()=>{
  const {consent,calls}=fixture({startAmbient(){throw Error("fixture unavailable")}});
  assert.equal(consent.toggle(),false);
  consent.play("navigation");
  assert.equal(consent.enabled(),false);
  assert.deepEqual(calls,[["volume",0.3],["volume",0],["stop"]]);
});
