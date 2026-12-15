"""RL reward contract package (StageGate-RSI, PreVision, ForkDPO, Re:Max).

The canonical implementation lives in ``rl/trainer/rewards.py`` so the rl
scaffold and the public ``morales`` package share one reward law without a
cross-root import at test time. ``morales.rl_contract.rewards`` loads that
module by path and re-exports its public names.
"""

from morales.rl_contract.rewards import __all__  # noqa: F401
