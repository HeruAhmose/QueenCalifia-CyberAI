import test from "node:test";
import assert from "node:assert/strict";
import {buildForecastInput,forecastSampleText,formatResearchPercent} from "./researchForecast.mjs";
test("each displayed nontelemetry mode has nonempty fictional input",()=>{
 for(const [mode,required] of Object.entries({regime_detection:["prices","window"],scenario:["holdings","scenarios"],signal_ensemble:["signals"],risk_budget:["holdings"]})){
  const data=buildForecastInput(mode,null,forecastSampleText(mode));
  assert.ok(required.every(key=>Object.hasOwn(data,key)));
 }
});
test("telemetry requires context and is observations-only",()=>{
 assert.throws(()=>buildForecastInput("telemetry_forecast",null,"{}"));
 assert.deepEqual(buildForecastInput("telemetry_forecast",{asset_type:"synthetic",symbol:"FIX"},"{}"),{asset_type:"synthetic",symbol:"FIX",horizon:"observations_only"});
});
test("unsupported mode and malformed JSON reject",()=>{
 assert.throws(()=>buildForecastInput("optimization",null,"{}"));
 for(const v of ["[]","null","0","not json"]) assert.throws(()=>buildForecastInput("risk_budget",null,v));
});
test("missing or nonfinite values are never displayed as zero",()=>{
 for(const v of [undefined,null,NaN,Infinity,"0",1e308]) assert.equal(formatResearchPercent(v),"Unavailable");
 assert.equal(formatResearchPercent(0),"0.00%");
 assert.equal(formatResearchPercent(.025),"2.50%");
});
