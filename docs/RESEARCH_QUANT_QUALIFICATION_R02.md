# Research & Quant — qualification R03

This is a data-integrity, input-validation and presentation correction, not a predictive model certification or trade-execution release. Original baseline `10c8d639b6d7a2e8604fda86fd020e0b5ad804f0`. Market, Forecast, Portfolio and Quant remain research-only. Authentication and admin gates are retained.

## Evidence boundaries

- Provider adapters can be exercised through fictional responses only. No provider credentials, actual customer holdings, live brokerage, or live market execution were used.
- The cache verifies the existing SHA-256 checksum on reads (integrity check, not cryptographic source authenticity). A repeated cached receipt retains its original ingestion timestamp; exact duplicate ingestion is serialized. Legacy histories are not deleted or rewritten. Provider event-time provenance, cross-provider normalization, revisions and irregular sampling still require qualification.
- The [ECB reference-rate convention](https://www.ecb.europa.eu/stats/policy_and_exchange_rates/euro_reference_exchange_rates/html/index.en.html) is foreign currency per EUR. Direct EUR-base and reciprocal EUR-quote values now carry explicit units; non-EUR crosses fail closed. A versioned cache excludes earlier incorrectly labeled records; legacy observations remain retained for audit but cannot supply history or valuation. Refreshes of the same provider date and same rate are deduplicated without restamping first ingestion; revised values remain distinct receipts. Reference rates are informational, not executable quotes.
- History retrieval orders by stored ingestion timestamp and accepts explicit past cutoffs, not future data. Annualization requires an explicit daily sampling basis; stored market telemetry is descriptive, not a qualified daily close series.
- Invalid/missing holdings, prices, ranges and unsupported modes fail closed. All five displayed research modes have editable fictional inputs or require a snapshot; they must return a completed receipt. Invalid calls no longer leave an unexplained pending result.
- The supplied-return/risk arithmetic is not a mean-variance optimization, calibrated risk, or a trading recommendation. Optional quantum execution remains unqualified and is not dispatched. Unavailable numeric outputs are not shown as zero.
- Research review receipts are not authorization to trade. User-isolation across shared API key identities, real provider timestamps, model validation, credentials and production qualification remain separate gates.

## Reproduction

`python scripts/ci/check_research_quant_contract.py` exercises exact code using fake data, test-only SQLite and a network-blocking harness. It fails unless all 50 assertions pass. `node --test frontend/src/utils/researchForecast.test.mjs` tests the fictional input and unavailable-percentage UI contracts. Protected PostgreSQL tests independently exercise cutoff ordering and concurrent fixture deduplication against the explicitly provisioned CI database.

The original private audit reproduced 13 gaps. The corrected synthetic walk-forward fixture held 264 chronological decisions with 175 directional classifications and 148 correct; the elementary last-move baseline was correct 150 times on those same 175 covered decisions. The synthetic reversal sequence now abstains rather than treating unknown-frequency observations as a daily-qualified regime. This is not performance outperformance, a real market backtest, a calibrated probability, or a claim about any real asset. A separately frozen historical holdout and comparative evaluation are required before future prediction claims.
