"""Phase 5 attacker/benign-behaviour simulators.

Every simulator in this package is a benign, project-written script that
imitates attacker (or ordinary-user) *shape* of traffic against D3c0ix's
own decoy services, running entirely inside this isolated lab stack. None
of this code sends traffic anywhere outside the local decoy services
started by `evaluation.harness`, executes anything it receives, or
targets any system other than this project's own honeypot.

Each simulator calls `simulators.ground_truth.record_ground_truth()` as it
generates traffic, so `evaluation.harness` has real, known-label ground
truth to score the Phase 3/4 pipelines against.
"""
