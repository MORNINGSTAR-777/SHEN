"""Utility wrapper to expose a PyTorch model with the same get/set weight API as the NumPy implementation.
Allows Flower to exchange model parameters as plain NumPy arrays.
"""

from __future__ import annotations

import torch

from .model import ThreatMLP


class TorchModelWrapper:
    """Wraps :class:`ThreatMLP` so that ``get_weights`` returns a dict of NumPy arrays
    and ``set_weights`` accepts a dict of NumPy arrays.
    """

    def __init__(self) -> None:
        self.model = ThreatMLP()
        # Ensure model is on CPU for simplicity (no GPU in this environment)
        self.model.to(torch.device("cpu"))

    def get_weights(self) -> dict[str, "numpy.ndarray"]:
        """Return a copy of the model's ``state_dict`` as NumPy arrays.
        The keys match those used by the NumPy ``ThreatNeuralNet`` implementation.
        """
        return {k: v.detach().cpu().numpy() for k, v in self.model.state_dict().items()}

    def set_weights(self, weights: dict[str, "numpy.ndarray"]) -> None:
        """Load weights (provided as NumPy arrays) into the PyTorch model.
        ``weights`` must contain all parameters required by ``ThreatMLP``.
        """
        state = {k: torch.tensor(v) for k, v in weights.items()}
        self.model.load_state_dict(state, strict=True)
