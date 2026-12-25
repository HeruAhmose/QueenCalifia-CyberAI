import assert from "node:assert/strict";
import {test} from "node:test";
import {validateConversationConfig,validateConversationReply,submitConversationOnce} from "./conversationResponse.mjs";
const config={name:"Queen Califia",persona:"Educational",welcome_message:"Welcome",capabilities:["research"]};
const answer={reply:"Fixture reply",memories_added:[{key:"goal",value:"fictional"}]};

test("valid config retains the exact response",()=>assert.equal(validateConversationConfig(config),config));
test("normal reply/no memories remain unchanged",()=>{
 assert.equal(validateConversationReply(answer),answer);
 const blankMemory={reply:"A reply",memories_added:[]};assert.equal(validateConversationReply(blankMemory),blankMemory);
});
for(const invalid of [null,[],{},true, { ...config,name:" " },{...config,name:{}},{...config,persona:[]},{...config,welcome_message:null},{...config,capabilities:"research"},{...config,capabilities:[null]},{...config,capabilities:[" "]}]){
 test("invalid config "+JSON.stringify(invalid),()=>assert.throws(()=>validateConversationConfig(invalid),/Configuration response was invalid/));
}
for(const invalid of [null,[],{},true,{...answer,reply:" "},{...answer,reply:{}},{...answer,reply:null},{...answer,memories_added:null},{...answer,memories_added:"abc"},{...answer,memories_added:[null]},{...answer,memories_added:[{key:{},value:"goal"}]},{...answer,memories_added:[{key:"goal",value:{}}]}]){
 test("invalid reply "+JSON.stringify(invalid),()=>assert.throws(()=>validateConversationReply(invalid),/Conversation response was invalid/));
}

const okResponse = {ok:true,status:200,json:async()=>answer};
const init={method:"POST",body:'{"message":"fictional"}'};
const url="https://example.invalid/api/chat/";
test("one successful response retains its exact data and request",async()=>{
 let calls=0;
 const out=await submitConversationOnce(async(u,i)=>{calls++;assert.equal(u,url);assert.equal(i,init);return okResponse},url,init);
 assert.equal(out,answer);assert.equal(calls,1);
});
for(const status of [408,500,502,503,504]){
 test("ambiguous HTTP "+status+" is not retried",async()=>{
  let calls=0;await assert.rejects(()=>submitConversationOnce(async()=>{calls++;return {ok:false,status}},url,init),/may have been received; no automatic resend/);assert.equal(calls,1);
 });
}
for(const detail of ["Failed to fetch","NetworkError","timeout","aborted"]){
 test("ambiguous "+detail+" is not retried",async()=>{
  let calls=0;await assert.rejects(()=>submitConversationOnce(async()=>{calls++;throw new Error(detail)},url,init),/may have been received; no automatic resend/);assert.equal(calls,1);
 });
}
for(const status of [400,401,403,429]){
 test("definite HTTP "+status+" is not retried",async()=>{
  let calls=0;await assert.rejects(()=>submitConversationOnce(async()=>{calls++;return {ok:false,status}},url,init),new RegExp("HTTP "+status));assert.equal(calls,1);
 });
}
for(const bad of [{},null,{...answer,reply:{}},{...answer,memories_added:[null]}]){
 test("malformed successful response is uncertain "+JSON.stringify(bad),async()=>{
  let calls=0;await assert.rejects(()=>submitConversationOnce(async()=>{calls++;return {ok:true,status:200,json:async()=>bad}},url,init),/may have been received; no automatic resend/);assert.equal(calls,1);
 });
}
test("unparseable successful response is uncertain",async()=>{
 let calls=0;await assert.rejects(()=>submitConversationOnce(async()=>{calls++;return {ok:true,status:200,json:async()=>{throw new SyntaxError("invalid JSON")}}},url,init),/may have been received; no automatic resend/);assert.equal(calls,1);
});
