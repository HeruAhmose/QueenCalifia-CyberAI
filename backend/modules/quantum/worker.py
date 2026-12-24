"""Optional quantum-library feature probe and unqualified research illustrations.

No hardware access, simulator qualification, or mean-variance optimization
claim. The legacy circuit is not dispatched through the portfolio research
worker. Only the explicitly labelled classical inverse-variance illustration
is returned.
"""
from __future__ import annotations
from ..forecast.validation import number

QISKIT_AVAILABLE = False
BRAKET_AVAILABLE = False

try:
    from qiskit import QuantumCircuit
    from qiskit_aer import AerSimulator
    QISKIT_AVAILABLE = True
except ImportError:
    pass

try:
    import braket  # noqa: F401 — feature probe only
    BRAKET_AVAILABLE = bool(braket)
except ImportError:
    pass


def get_quantum_status() -> dict:
    """Report which quantum backends are available."""
    return {
        "qiskit_available": QISKIT_AVAILABLE,
        "braket_available": BRAKET_AVAILABLE,
        "active_backend": _active_backend(),
        "note": "Optional installed-package probe only; no qualified optimizer, hardware access, or decision authority.",
    }


def _active_backend() -> str:
    return "classical_fallback"


def run_portfolio_optimization(
    assets: list[str],
    expected_returns: list[float],
    covariance: list[list[float]],
    risk_tolerance: float = 0.5,
) -> dict:
    """
    Return only the unqualified inverse-variance illustration.
    Installed optional simulator packages do not establish a verified objective.
    """
    # The optional circuit does not implement or verify a mean-variance
    # objective; keep it unqualified, rather than presenting sampled bits as an optimizer.
    result = _classical_portfolio_opt(assets, expected_returns, covariance, risk_tolerance)
    result["backend"] = "classical"
    result["quantum_status"] = "unqualified_not_executed"
    result["note"] = "Inverse-variance illustration only. Expected returns, risk tolerance and off-diagonal covariance are not used. No trading signal or allocation recommendation."
    return result


def _qiskit_portfolio_opt(
    assets: list[str],
    returns: list[float],
    cov: list[list[float]],
    risk_tolerance: float,
) -> dict:
    """Simplified quantum-inspired portfolio optimization via Qiskit."""
    n = len(assets)

    # Create a simple variational circuit
    qc = QuantumCircuit(n)
    for i in range(n):
        qc.h(i)
        qc.ry(returns[i] * 3.14159, i)
    for i in range(n - 1):
        qc.cx(i, i + 1)
    qc.measure_all()

    sim = AerSimulator()
    job = sim.run(qc, shots=1024)
    counts = job.result().get_counts()

    # Interpret measurement outcomes as portfolio weight candidates
    best_bitstring = max(counts, key=counts.get)
    weights = [int(b) for b in best_bitstring[:n]]
    total = sum(weights) or 1
    normalized = [w / total for w in weights]

    return {
        "assets": assets,
        "suggested_weights": {a: round(w, 4) for a, w in zip(assets, normalized)},
        "method": "qaoa_inspired_variational",
        "shots": 1024,
        "top_measurement": best_bitstring,
        "measurement_counts": len(counts),
    }


def _classical_portfolio_opt(
    assets: list[str],
    returns: list[float],
    cov: list[list[float]],
    risk_tolerance: float,
) -> dict:
    """Inverse-variance illustration; not equal-risk-contribution or mean-variance optimization."""
    if not isinstance(assets, list) or not 2 <= len(assets) <= 100 or not all(isinstance(a, str) and a.strip() for a in assets) or len(set(assets)) != len(assets):
        raise ValueError("distinct research asset labels required")
    n = len(assets)
    if not isinstance(cov, list) or len(cov) != n or any(not isinstance(row, list) or len(row) != n for row in cov):
        raise ValueError("covariance illustration requires a square input matrix")
    variances = [number(cov[i][i], "diagonal variance", minimum=1e-8) for i in range(n)]
    inv_var = [1.0 / max(v, 1e-8) for v in variances]
    total = sum(inv_var)
    weights = [iv / total for iv in inv_var]

    return {
        "assets": assets,
        "suggested_weights": {a: round(w, 4) for a, w in zip(assets, weights)},
        "method": "inverse_variance",
        "objective_optimized": False,
        "inputs_used": ["covariance_diagonal"],
        "inputs_not_used": ["expected_returns", "risk_tolerance", "off_diagonal_covariance"],
    }
