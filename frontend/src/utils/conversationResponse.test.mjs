import assert from "node:assert/strict";
import {test} from "node:test";
import {validateConversationConfig,validateConversationReply} from "./conversationResponse.mjs";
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
