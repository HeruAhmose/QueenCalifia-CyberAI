import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
const source = readFileSync(new URL('../frontend/src/utils/qcNormalize.js', import.meta.url), 'utf8');
const { summarizeRemediationExecution: summary } = await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
const exact = {status:'completed',commands_attempted:1,commands_succeeded:1,title:'fixture'};
const held = {status:'held',commands_attempted:0,commands_succeeded:0};
const failed = {status:'failed',commands_attempted:1,commands_succeeded:0};
const legacy = {status:'completed',title:'unverified legacy'};
const cases = [
 [{plan:{status:'completed',actions:[exact]}},[1,0,0,0,true]],
 [{phases:{execution:{status:'held',actions:[held]}}},[0,1,0,0,false]],
 [{plan:{status:'partial',actions:[exact,failed]}},[1,0,1,0,false]],
 [{plan:{status:'completed',actions:[legacy]}},[0,0,0,1,false]],
 [{plan:{status:'completed',actions:[{...exact,commands_attempted:'1'}]}},[0,0,0,1,false]],
 [{plan:{status:'completed',actions:[{...exact,commands_succeeded:0}]}},[0,0,0,1,false]],
 [{plan:{status:'completed',actions:[]}},[0,0,0,0,false]],
 [{actions_executed:['legacy'],actions_applied:['unverified']},[0,0,0,0,false]],
 [null,[0,0,0,0,false]],
 [{plan:{status:'partial',actions:[exact,held,failed,legacy]}},[1,1,1,1,false]]
];
for(const [r,e] of cases){const a=summary(r);assert.deepEqual([a.completed,a.held,a.failed,a.unverified,a.commandComplete],e);assert.equal(a.mitigationVerified,false)}
const dashboard=readFileSync(new URL('../frontend/src/QueenCalifia_Unified_Command_Dashboard.jsx',import.meta.url),'utf8');
assert.ok(dashboard.includes('Mitigation not independently verified.')&&!dashboard.includes('✅ Actions applied:'));
console.log('REMEDIATION_UI_RECEIPTS_INERT=PASS',cases.length+1);
