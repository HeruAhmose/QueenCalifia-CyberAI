// UI specimens are fictional. Nothing here predicts or executes a trade.
export const SAMPLE_FORECAST_INPUTS = {
  regime_detection: {prices: Array.from({length: 25}, (_,i) => 100 + i * 0.1),window:20,sampling:"unspecified"},
  scenario: {holdings: {"FIX-A":60,"FIX-B":40},scenarios:[{name:"Fictional shock","FIX-A":-0.1,"FIX-B":0.05}]},
  signal_ensemble: {signals:[{name:"Fixture A",direction:0,confidence:0.5},{name:"Fixture B",direction:0,confidence:0.5}]},
  risk_budget: {holdings: {"FIX-A":60,"FIX-B":40},max_drawdown:0.15},
};
export const forecastSampleText = type => JSON.stringify(SAMPLE_FORECAST_INPUTS[type] ?? {}, null, 2);
export function buildForecastInput(type, snapshot, text) {
  if (type === "telemetry_forecast") {
    if (!snapshot?.asset_type || !snapshot?.symbol) throw new Error("Load a research snapshot first.");
    return {asset_type:snapshot.asset_type,symbol:snapshot.symbol,horizon:"observations_only"};
  }
  if (!Object.hasOwn(SAMPLE_FORECAST_INPUTS,type)) throw new Error("Research mode not implemented.");
  const parsed = JSON.parse(text);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Research input must be a JSON object.");
  return parsed;
}
export function formatResearchPercent(value) {
  return typeof value === "number" && Number.isFinite(value) && Number.isFinite(value * 100)
    ? (value * 100).toFixed(2) + "%" : "Unavailable";
}
