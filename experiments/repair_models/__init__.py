"""Repair model evaluation: a model repairs GraftyVul samples, and each sample's tests and exploit grade the patches.

The samples are up to 200 of a sample folder, such as data/main, drawn at
random and stratified by CWE. The models are Claude Haiku 5.5, Claude Sonnet 5.5 and GLM
5.3 in FP8 on Fireworks. Run it with python3 -m experiments.repair_models <repair|grade>.
"""
