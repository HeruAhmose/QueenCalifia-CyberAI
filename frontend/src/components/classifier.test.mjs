import test from "node:test";
import assert from "node:assert/strict";
import {
  teach,
  seed,
  predict,
  reference,
  complete,
  evaluate,
  rules,
} from "./classifier.js";
import replay from "./publicReplay.json" with { type: "json" };
test("captured labels agree with the four existing policy records", () => {
  for (const r of replay.requests)
    assert.equal(
      rules[reference(r.role, Math.round(r.confidence * 100))],
      r.rule,
    );
});
test("a reviewed example changes predictions without changing policy or leaking holdout labels", () => {
  assert.equal(predict(seed, "analyst", 91), 2);
  const next = teach(seed, "analyst", 91);
  assert.equal(predict(next, "analyst", 91), 1);
  assert.equal(reference("analyst", 91), 1);
  for (let i = 0; i <= 100; i += 2)
    assert.equal(teach(next, "analyst", i), next);
  assert.equal(teach(next, "analyst", 91), next);
  assert.ok(evaluate(next).matched > evaluate(seed).matched);
  assert.deepEqual(evaluate(complete()), { matched: 101, total: 102 });
  assert.equal(predict(complete(), "analyst", 92), 1);
  assert.equal(reference("analyst", 92), 2);
});

import { roles } from './classifier.js';
import { classroomEvidenceCase } from './classroomEvidence.js';
const oracle = (role, n) => role === 'viewer' ? 0 : n < 92 ? 1 : 2;
const nearest = (samples, n) => [...samples].sort((a, b) => Math.abs(n-a) - Math.abs(n-b) || a-b)[0];

test('all 202 reference labels match the independent fictional role/threshold oracle', () => {
  assert.deepEqual(new Set(roles), new Set(['viewer','analyst']));
  for (const role of roles) for (let n=0;n<=100;n++) assert.equal(reference(role,n),oracle(role,n),`${role} ${n}`);
});

test('every held-out even score and invalid sample is refused without touching the other role', () => {
  const before = structuredClone(seed);
  for (const role of roles) {
    const other=role==='viewer'?'analyst':'viewer';
    for(let n=0;n<=100;n++) {
      const next=teach(seed,role,n);
      if(n%2===0 || seed[role].includes(n)) assert.equal(next,seed);
      else {
        assert.notEqual(next,seed);
        assert.deepEqual(next[other],before[other]);
        assert.equal(next[other],seed[other]);
        assert.equal(next[role].length,before[role].length+1);
        assert.equal(predict(next,role,n),oracle(role,n));
        assert.equal(teach(next,role,n),next);
      }
    }
    for(const n of [-1,101,1.5,NaN,Infinity,'91',null,true]) assert.equal(teach(seed,role,n),seed);
  }
  for(const role of ['unknown','__proto__',null]) assert.equal(teach(seed,role,91),seed);
  assert.deepEqual(seed,before);
});

test('independent nearest-neighbor oracle agrees across 20 role-isolated curricula and 202 cases each', () => {
  const before=structuredClone(seed);
  for(let variant=0;variant<20;variant++) {
    let model=seed;
    for(let i=0;i<17;i++) {
      const role=roles[(variant+i)%2];
      const n=2*((variant*13+i*7)%50)+1;
      model=teach(model,role,n);
    }
    for(const role of roles) for(let n=0;n<=100;n++) assert.equal(predict(model,role,n),oracle(role,nearest(model[role],n)));
    let matches=0;for(const role of roles) for(let n=0;n<=100;n+=2) matches+=Number(predict(model,role,n)===oracle(role,n));
    assert.deepEqual(evaluate(model),{matched:matches,total:102});
  }
  assert.deepEqual(seed,before);
});

test('all three complete teaching orders retain precisely 100 odd samples and the one intentional holdout error', () => {
  const odd=Array.from({length:50},(_,i)=>2*i+1);
  const orders=[odd,[...odd].reverse(),[...odd.filter((_,i)=>i%2===1),...odd.filter((_,i)=>i%2===0)]];
  for(const order of orders) {
    let model=seed;
    for(const n of order) for(const role of roles) model=teach(model,role,n);
    for(const role of roles) assert.deepEqual([...model[role]].sort((a,b)=>a-b),odd);
    assert.deepEqual(evaluate(model),{matched:101,total:102});
    const mismatches=[];
    for(const role of roles)for(let n=0;n<=100;n+=2)if(reference(role,n)!==predict(model,role,n))mismatches.push([role,n]);
    assert.deepEqual(mismatches,[['analyst',92]]);
  }
});

test('all 1,818 possible synthetic evidence identities have distinct safe filenames and keys', () => {
  const keys=new Set(),names=new Set();
  for(const role of roles)for(let n=0;n<=100;n++)for(let guess=0;guess<3;guess++)for(let expected=0;expected<3;expected++){
    const c=classroomEvidenceCase(role,n,guess,expected);
    assert.match(c.filename,/^queen-califia-classroom-(viewer|analyst)-c\d{3}-prediction-[a-z-]+-policy-[a-z-]+-3840x2160\.png$/);
    assert(!keys.has(c.key));assert(!names.has(c.filename));keys.add(c.key);names.add(c.filename);
  }
  assert.equal(keys.size,1818);assert.equal(names.size,1818);
  assert.equal(classroomEvidenceCase('analyst',91,2,1).filename,'queen-califia-classroom-analyst-c091-prediction-human-review-policy-below-threshold-3840x2160.png');
});

test('invalid synthetic case fields cannot become export identity', () => {
  for(const args of [['../unsafe',91,2,1],['viewer',-1,0,0],['analyst',101,2,2],['analyst',91.5,1,1],['analyst','91',2,1],['analyst',91,3,1],['analyst',91,2,-1],['analyst',91,NaN,1],['analyst',91,2,null]]) assert.throws(()=>classroomEvidenceCase(...args),/Invalid synthetic classroom case/);
});
